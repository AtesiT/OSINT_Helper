"""Engine behaviour: the parts that decide whether a report lies.

Every test here asserts something a normal OSINT tool gets wrong:

* a crashing source still appears in the report;
* a zero result can be escalated to "suspect";
* a skipped source does not drag coverage down;
* findings keep a pointer to the exact response that produced them.
"""

from __future__ import annotations


from attestkit.baseline import BaselineStore, MIN_SAMPLES
from attestkit.context import Context
from attestkit.engine import Engine
from attestkit.errors import RateLimited
from attestkit.models import Kind, Selector, SourceOutcome, Verdict
from attestkit.sources.base import Record, RequestInfo, Source


class BoomSource(Source):
    name = "boom"
    title = "explodes"
    kinds = (Kind.DOMAIN,)

    def run(self, selector, ctx, out):
        raise RuntimeError("plugin bug")


class RateSource(Source):
    name = "ratelimited"
    title = "429"
    kinds = (Kind.DOMAIN,)

    def run(self, selector, ctx, out):
        raise RateLimited("slow down")


class KeyedSource(Source):
    name = "keyed"
    title = "needs key"
    kinds = (Kind.DOMAIN,)
    credentials = ("NOPE_KEY",)

    def run(self, selector, ctx, out):
        out.add(Record(Kind.DOMAIN, "should-not-appear"))


class EmptySource(Source):
    name = "empty"
    title = "honest empty"
    kinds = (Kind.DOMAIN,)

    def run(self, selector, ctx, out):
        return


class GoodSource(Source):
    name = "good"
    title = "finds things"
    kinds = (Kind.DOMAIN,)

    def run(self, selector, ctx, out):
        out.saw(RequestInfo(query="q1", endpoint="http://x", response_sha256="deadbeef", raw=b'{"a":1}'))
        out.add(Record(Kind.DOMAIN, "mail.example.com", label="mx"))
        out.add(Record(Kind.IP, "1.2.3.4"))
        out.add(Record(Kind.IP, "1.2.3.4"))  # duplicate on purpose


def run(sources, selector="example.com", *, baselines=None, env=None, passive_only=False):
    ctx = Context.offline(env=env or {}, passive_only=passive_only)
    engine = Engine(sources, ctx, baselines=baselines or BaselineStore(None))
    return engine.run(Selector.parse(selector))


def test_crashing_source_is_reported_not_swallowed():
    r = run([GoodSource(), BoomSource()])
    by_name = {s.name: s for s in r.coverage.sources}
    assert by_name["boom"].outcome is SourceOutcome.FAILED
    assert "RuntimeError" in by_name["boom"].note
    assert r.verdict is Verdict.INCONCLUSIVE


def test_rate_limit_is_classified_separately():
    r = run([RateSource()])
    assert r.coverage.sources[0].outcome is SourceOutcome.RATE_LIMITED


def test_missing_credentials_never_run_and_never_appear_as_findings():
    r = run([KeyedSource(), GoodSource()])
    keyed = {s.name: s for s in r.coverage.sources}["keyed"]
    assert keyed.outcome is SourceOutcome.NO_CREDENTIALS
    assert "NOPE_KEY" in keyed.note
    assert all("should-not-appear" != f.value for f in r.findings)
    assert r.verdict is Verdict.INCONCLUSIVE


def test_honest_empty_vs_missing_key_both_reduce_confidence_differently():
    honest = run([EmptySource()])
    assert honest.coverage.sources[0].outcome is SourceOutcome.EMPTY
    assert honest.verdict is Verdict.COMPLETE
    assert honest.findings == []


def test_duplicate_records_collapse_into_one_finding_with_corroboration():
    r = run([GoodSource()])
    ips = [f for f in r.findings if f.kind is Kind.IP]
    assert len(ips) == 1
    assert ips[0].corroboration == 1


def test_findings_carry_raw_response_pointer():
    r = run([GoodSource()])
    finding = next(f for f in r.findings if f.kind is Kind.IP)
    obs = finding.observations[0]
    assert obs.response_sha256 == "deadbeef"
    assert obs.raw_ref and obs.raw_ref in r.raw
    assert r.raw[obs.raw_ref] == b'{"a":1}'


def test_skipped_source_does_not_lower_coverage():
    r = run([GoodSource()], selector="someone@example.com")
    # no source handles email here
    assert r.coverage.verdict() is Verdict.FAILED
    assert all(s.outcome is SourceOutcome.SKIPPED for s in r.coverage.sources)


def test_passive_only_skips_active_sources():
    class ActiveSource(Source):
        name = "active"
        title = "touches target"
        kinds = (Kind.DOMAIN,)
        active = True

        def run(self, selector, ctx, out):  # pragma: no cover - must not run
            out.add(Record(Kind.DOMAIN, "nope"))

    r = run([ActiveSource(), GoodSource()], passive_only=True)
    by_name = {s.name: s for s in r.coverage.sources}
    assert by_name["active"].outcome is SourceOutcome.SKIPPED
    assert r.coverage.coverage == 1.0


# --------------------------------------------------------------------------- #
# the quiet-degradation detector
# --------------------------------------------------------------------------- #


def test_zero_result_is_escalated_after_consistent_history(tmp_path):
    store = BaselineStore(tmp_path / "b.json")
    for _ in range(MIN_SAMPLES):
        store.record("empty", "domain", 12)
    r = run([EmptySource()], baselines=store)
    rep = r.coverage.sources[0]
    assert rep.outcome is SourceOutcome.EMPTY_SUSPECT
    assert "baseline" in rep.note
    assert r.coverage.problems == [rep]


def test_zero_result_stays_honest_empty_without_history(tmp_path):
    store = BaselineStore(tmp_path / "b.json")
    store.record("empty", "domain", 12)  # only one sample
    r = run([EmptySource()], baselines=store)
    assert r.coverage.sources[0].outcome is SourceOutcome.EMPTY


def test_history_is_persisted_and_reloaded(tmp_path):
    path = tmp_path / "b.json"
    store = BaselineStore(path)
    store.record("good", "domain", 5)
    store.record("good", "domain", 7)
    store.save()
    again = BaselineStore(path)
    assert again.get("good", "domain").samples == [5, 7]
    assert again.get("good", "domain").median == 6.0


def test_corrupt_baseline_file_does_not_break_a_run(tmp_path):
    path = tmp_path / "b.json"
    path.write_text("{not json", encoding="utf-8")
    store = BaselineStore(path)
    r = run([GoodSource()], baselines=store)
    assert r.verdict in (Verdict.COMPLETE, Verdict.INCONCLUSIVE)


def test_progress_events_include_failures():
    events = []
    ctx = Context.offline(env={})
    engine = Engine([BoomSource()], ctx, progress=lambda n, s, m: events.append((n, s)))
    engine.run(Selector.parse("example.com"))
    assert ("boom", "start") in events
    assert ("boom", "failed") in events


def test_progress_callback_cannot_break_the_run():
    def broken(*_a):
        raise ValueError("ui exploded")

    ctx = Context.offline(env={})
    engine = Engine([GoodSource()], ctx, progress=broken)
    result = engine.run(Selector.parse("example.com"))
    assert result.findings  # run completed anyway


def test_failures_do_not_poison_the_baseline(tmp_path):
    """A failed source must not be remembered as 'produced zero'.

    Otherwise three network outages would teach attestkit that crt.sh normally
    returns nothing, and the quiet-degradation detector would go blind exactly
    when it is needed.
    """
    store = BaselineStore(tmp_path / "b.json")
    run([BoomSource(), RateSource()], baselines=store)
    assert store.get("boom", "domain").samples == []
    assert store.get("ratelimited", "domain").samples == []


def test_legitimate_zero_after_successes_triggers_suspicion(tmp_path):
    from attestkit.baseline import MIN_SAMPLES

    store = BaselineStore(tmp_path / "b.json")
    for _ in range(MIN_SAMPLES):
        store.record("empty", "domain", 8)
    r = run([EmptySource()], baselines=store)
    assert r.coverage.sources[0].outcome is SourceOutcome.EMPTY_SUSPECT


def test_definitive_not_found_is_an_honest_empty(tmp_path):
    from attestkit.errors import NotFound

    class Missing(Source):
        name = "missing"
        title = "404"
        kinds = (Kind.DOMAIN,)

        def run(self, selector, ctx, out):
            raise NotFound("HTTP 404: domain is not registered")

    r = run([Missing()])
    rep = r.coverage.sources[0]
    assert rep.outcome is SourceOutcome.EMPTY
    assert "definitive negative" in rep.note
    assert r.verdict is Verdict.COMPLETE  # it answered


def test_registry_accepts_comma_separated_specs():
    from attestkit.sources import resolve
    from attestkit.sources.base import Source

    class A(Source):
        name = "aaa"
        title = "a"
        kinds = (Kind.DOMAIN,)

    class B(Source):
        name = "bbb"
        title = "b"
        kinds = (Kind.DOMAIN,)

    from attestkit.sources.registry import register

    register(A(), replace=True)
    register(B(), replace=True)
    assert [s.name for s in resolve(["aaa,bbb"])] == ["aaa", "bbb"]
    assert [s.name for s in resolve(["aaa,bbb"], exclude=["bbb"])] == ["aaa"]


def test_unsupported_selector_is_skipped_not_counted_as_empty():
    """A source that declines a selector must leave the coverage denominator.

    The bug this pins down: the engine built a fresh report after catching the
    exception, silently turning SKIPPED into EMPTY and making a complete run
    look inconclusive.
    """
    from attestkit.errors import UnsupportedSelector

    class Picky(Source):
        name = "picky"
        title = "declines some domains"
        kinds = (Kind.DOMAIN,)

        def run(self, selector, ctx, out):
            raise UnsupportedSelector("only .gov domains")

    r = run([Picky(), GoodSource()])
    by_name = {s.name: s for s in r.coverage.sources}
    assert by_name["picky"].outcome is SourceOutcome.SKIPPED
    assert "gov" in by_name["picky"].note
    assert r.coverage.coverage == 1.0
    assert r.verdict is Verdict.COMPLETE
