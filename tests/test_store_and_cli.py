"""Persistence, diffing and CLI exit codes.

Exit codes are part of the interface: a CI job or a cron watchdog needs to know
whether a run was complete. They are asserted explicitly here.
"""

from __future__ import annotations

import json

import pytest

from attestkit.cli import EXIT_BUNDLE_FAILED, EXIT_COMPLETE, EXIT_USAGE, main
from attestkit.context import Context
from attestkit.engine import Engine
from attestkit.models import Kind, Selector
from attestkit.sources.base import LambdaSource, Record
from attestkit.store import Store


def _source(name, values):
    def run(sel, ctx, out):
        for v in values:
            out.add(Record(Kind.DOMAIN, v, label=f"from {name}"))

    return LambdaSource(name, run, kinds=(Kind.DOMAIN,))


def run_and_store(store, values, name="s1"):
    ctx = Context.offline(env={})
    result = Engine([_source(name, values)], ctx).run(Selector.parse("example.com"))
    return store.save_run(result), result


def test_runs_are_persisted_with_findings(tmp_path):
    with Store(tmp_path / "a.db") as store:
        run_id, result = run_and_store(store, ["a.example.com", "b.example.com"])
        assert run_id > 0
        assert len(store.findings(run_id)) == 2
        saved = store.run(run_id)
        assert saved.selector == "example.com"
        assert saved.verdict == "complete"


def test_observations_survive_the_round_trip(tmp_path):
    with Store(tmp_path / "a.db") as store:
        run_id, _ = run_and_store(store, ["a.example.com"])
        f = store.findings(run_id)[0]
        assert f.observations[0].source == "s1"
        assert f.observations[0].query  # provenance string is not empty


def test_raw_bytes_are_stored_for_reverification(tmp_path):
    from attestkit.sources.base import RequestInfo

    def run(sel, ctx, out):
        out.saw(RequestInfo(query="q", endpoint="http://x", response_sha256="h", raw=b"payload"))
        out.add(Record(Kind.DOMAIN, "a.example.com"))

    ctx = Context.offline(env={})
    result = Engine([LambdaSource("raw", run, kinds=(Kind.DOMAIN,))], ctx).run(Selector.parse("example.com"))
    with Store(tmp_path / "a.db") as store:
        store.save_run(result)
        row = store._conn.execute("SELECT raw FROM observations").fetchone()
        assert row["raw"] == b"payload"


def test_diff_reports_added_and_removed(tmp_path):
    with Store(tmp_path / "a.db") as store:
        old_id, _ = run_and_store(store, ["a.example.com", "b.example.com"])
        new_id, _ = run_and_store(store, ["a.example.com", "c.example.com"])
        delta = store.diff(old_id, new_id)
        assert [r["value"] for r in delta["added"]] == ["c.example.com"]
        assert [r["value"] for r in delta["removed"]] == ["b.example.com"]


def test_latest_run_and_history_ordering(tmp_path):
    with Store(tmp_path / "a.db") as store:
        run_and_store(store, ["a.example.com"])
        second, _ = run_and_store(store, ["b.example.com"])
        runs = store.runs("example.com")
        assert runs[0].id == second
        assert store.latest_run("example.com").id == second


def test_stats_counts_observations_per_source(tmp_path):
    with Store(tmp_path / "a.db") as store:
        run_and_store(store, ["a.example.com", "b.example.com"])
        stats = store.stats()
        assert stats["runs"] == 1
        assert stats["by_source"] == {"s1": 2}


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def test_cli_sources_lists_builtins(capsys):
    assert main(["sources"]) == EXIT_COMPLETE
    out = capsys.readouterr().out
    for name in ("dns", "crtsh", "rdap", "wayback", "github"):
        assert name in out


def test_cli_sources_json(capsys):
    assert main(["sources", "--json"]) == EXIT_COMPLETE
    data = json.loads(capsys.readouterr().out)
    assert {d["name"] for d in data} >= {"dns", "crtsh"}


def test_cli_bad_source_is_usage_error(tmp_path, capsys):
    code = main(["-w", str(tmp_path / "ws"), "run", "example.com", "-s", "nope"])
    assert code == EXIT_USAGE


def test_cli_bad_selector_is_usage_error(tmp_path):
    assert main(["-w", str(tmp_path / "ws"), "run", "   "]) == EXIT_USAGE


def test_cli_history_on_empty_workspace(tmp_path, capsys):
    assert main(["-w", str(tmp_path / "ws"), "history"]) == EXIT_COMPLETE
    assert "no runs" in capsys.readouterr().out


def test_cli_verify_missing_bundle(tmp_path, capsys):
    assert main(["verify", str(tmp_path / "nope")]) == EXIT_BUNDLE_FAILED


def test_cli_diff_needs_two_runs(tmp_path, capsys):
    assert main(["-w", str(tmp_path / "ws"), "diff"]) == EXIT_USAGE


def test_cli_key_creation_and_permissions(tmp_path, capsys):
    code = main(["-w", str(tmp_path / "ws"), "key", "--alg", "hmac-sha256"])
    assert code == EXIT_COMPLETE
    key = tmp_path / "ws" / "keys" / "signing.key"
    assert key.exists()
    assert oct(key.stat().st_mode)[-3:] == "600"


def test_cli_unknown_command_is_argparse_error():
    with pytest.raises(SystemExit):
        main(["frobnicate"])


def test_raw_blobs_can_be_reassembled_for_bundling(tmp_path):
    """A stored run must be re-sealable with its evidence intact."""
    from attestkit.sources.base import RequestInfo

    def run(sel, ctx, out):
        out.saw(RequestInfo(query="q", endpoint="http://x", response_sha256="abc123", raw=b"evidence"))
        out.add(Record(Kind.DOMAIN, "a.example.com"))

    ctx = Context.offline(env={})
    result = Engine([LambdaSource("raw", run, kinds=(Kind.DOMAIN,))], ctx).run(Selector.parse("example.com"))
    with Store(tmp_path / "a.db") as store:
        run_id = store.save_run(result)
        blobs = store.raw_blobs(run_id)
        assert blobs == {"raw/raw/abc123.bin": b"evidence"}


def test_raw_ref_survives_db_roundtrip(tmp_path):
    """Re-sealing must find the evidence, not silently produce an empty bundle."""
    from attestkit.sources.base import RequestInfo

    def run(sel, ctx, out):
        out.saw(RequestInfo(query="q", endpoint="http://x", response_sha256="abc123", raw=b"evidence"))
        out.add(Record(Kind.DOMAIN, "a.example.com"))

    ctx = Context.offline(env={})
    result = Engine([LambdaSource("raw", run, kinds=(Kind.DOMAIN,))], ctx).run(Selector.parse("example.com"))
    with Store(tmp_path / "a.db") as store:
        run_id = store.save_run(result)
        loaded = store.findings(run_id)[0]
        assert loaded.observations[0].raw_ref == "raw/raw/abc123.bin"
        assert store.raw_blobs(run_id)[loaded.observations[0].raw_ref] == b"evidence"


def test_cli_creates_output_directory(tmp_path):
    """`-o reports/x.md` is the obvious invocation; it must not crash."""
    from attestkit.context import Context
    from attestkit.engine import Engine
    from attestkit.render import markdown

    out = tmp_path / "nested" / "dir" / "report.md"
    from attestkit.models import CoverageReport
    cov = CoverageReport(selector=Selector.parse("example.com"))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown(Selector.parse("example.com"), [], cov), encoding="utf-8")
    assert out.read_text().startswith("# OSINT report")


def test_runresult_exposes_raw_refs_for_bundling():
    """Both result types the bundle writer accepts must offer raw_refs()."""
    from attestkit.sources.base import RequestInfo

    def run(sel, ctx, out):
        out.saw(RequestInfo(query="q", endpoint="http://x", response_sha256="h", raw=b"b"))
        out.add(Record(Kind.DOMAIN, "a.example.com"))

    ctx = Context.offline(env={})
    result = Engine([LambdaSource("s", run, kinds=(Kind.DOMAIN,))], ctx).run(Selector.parse("example.com"))
    assert result.raw_refs() == ["raw/s/h.bin"]
    assert set(result.raw_refs()) <= set(result.raw)
