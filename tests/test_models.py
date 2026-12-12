from __future__ import annotations

import pytest

from attestkit.models import (
    CoverageReport,
    Finding,
    Kind,
    Observation,
    Selector,
    SourceOutcome,
    SourceReport,
    Verdict,
    iso,
    merge_findings,
    utcnow,
)


@pytest.mark.parametrize(
    "raw,kind,value",
    [
        ("Example.COM", Kind.DOMAIN, "example.com"),
        ("www.example.com", Kind.DOMAIN, "example.com"),
        ("User@Example.com", Kind.EMAIL, "user@example.com"),
        ("@SomeHandle", Kind.USERNAME, "somehandle"),
        ("8.8.8.8", Kind.IP, "8.8.8.8"),
        ("2001:4860:4860::8888", Kind.IP, "2001:4860:4860::8888"),
        ("https://www.example.com/x?y=1", Kind.URL, "example.com"),
    ],
)
def test_selector_detection_and_normalisation(raw, kind, value):
    s = Selector.parse(raw)
    assert s.kind is kind
    assert s.value == value


def test_selector_unknown_is_not_an_error():
    s = Selector.parse("DE89 3704 0044 0532 0130 00")
    assert s.kind is Kind.UNKNOWN


def test_selector_email_domain_context():
    assert Selector.parse("a@b.example.com").domain == "b.example.com"
    assert Selector.parse("example.com").domain == "example.com"
    assert Selector.parse("someuser").domain is None


def test_empty_selector_rejected():
    with pytest.raises(ValueError):
        Selector.parse("   ")


def test_force_kind_overrides_detection():
    assert Selector.parse("acme", Kind.ORG).kind is Kind.ORG
    # forcing domain keeps the string but normalises it
    assert Selector.parse("WWW.Acme.io", Kind.DOMAIN).value == "acme.io"


def _obs(source="dns", outcome=SourceOutcome.OK, query="q"):
    return Observation(source=source, query=query, outcome=outcome, started_at=utcnow(), duration_ms=5)


def test_merge_findings_merges_observations_not_rows():
    a = Finding(Kind.IP, "1.1.1.1", [_obs("dns")])
    b = Finding(Kind.IP, "1.1.1.1", [_obs("shodan")])
    merged = merge_findings([a, b])
    assert len(merged) == 1
    assert merged[0].corroboration == 2
    assert merged[0].sources == ["dns", "shodan"]


def test_merge_findings_deduplicates_identical_observation():
    a = Finding(Kind.IP, "1.1.1.1", [_obs("dns", query="q")])
    b = Finding(Kind.IP, "1.1.1.1", [_obs("dns", query="q")])
    merged = merge_findings([a, b])
    assert len(merged[0].observations) == 1


def test_merge_is_case_insensitive_but_keeps_first_spelling():
    a = Finding(Kind.DOMAIN, "Example.com", [_obs("a")])
    b = Finding(Kind.DOMAIN, "example.COM", [_obs("b")])
    merged = merge_findings([a, b])
    assert len(merged) == 1
    assert merged[0].value == "Example.com"


def _report(*outcomes):
    return CoverageReport(
        selector=Selector.parse("example.com"),
        sources=[SourceReport(name=f"s{i}", title="t", outcome=o) for i, o in enumerate(outcomes)],
    )


def test_coverage_excludes_skipped_from_denominator():
    cov = _report(SourceOutcome.OK, SourceOutcome.SKIPPED, SourceOutcome.UNSUPPORTED)
    assert len(cov.applicable) == 1
    assert cov.coverage == 1.0
    assert cov.verdict() is Verdict.COMPLETE


def test_verdict_inconclusive_when_a_source_fails():
    cov = _report(SourceOutcome.OK, SourceOutcome.FAILED, SourceOutcome.EMPTY)
    assert cov.verdict() is Verdict.INCONCLUSIVE
    assert cov.coverage == pytest.approx(2 / 3)
    assert "2 of 3" in cov.headline()


def test_verdict_failed_when_nothing_answers():
    cov = _report(SourceOutcome.FAILED, SourceOutcome.RATE_LIMITED)
    assert cov.verdict() is Verdict.FAILED
    assert cov.confidence == "none"
    assert "No source was applicable" not in cov.headline()


def test_empty_suspect_counts_as_answered_but_is_a_problem():
    # The source did tell us something (it ran), but the run is suspicious.
    cov = _report(SourceOutcome.OK, SourceOutcome.EMPTY_SUSPECT)
    assert cov.verdict() is Verdict.COMPLETE
    assert len(cov.problems) == 1
    assert cov.problems[0].outcome is SourceOutcome.EMPTY_SUSPECT


def test_no_credentials_is_a_coverage_problem():
    cov = _report(SourceOutcome.OK, SourceOutcome.NO_CREDENTIALS)
    assert len(cov.problems) == 1
    assert cov.verdict() is Verdict.INCONCLUSIVE


def test_coverage_report_json_is_serialisable():
    import json

    cov = _report(SourceOutcome.OK, SourceOutcome.FAILED)
    cov.finished_at = utcnow()
    blob = json.dumps(cov.to_dict())
    assert "inconclusive" in blob
    assert "coverage" in blob


def test_iso_appends_z_and_strips_tz():
    assert iso(utcnow()).endswith("Z")
    assert "+00:00" not in iso(utcnow())
    assert iso(None) is None


def test_full_coverage_of_a_subset_is_partial_not_complete():
    """`-s dns` answering fine does not mean the investigation was complete."""
    cov = CoverageReport(
        selector=Selector.parse("example.com"),
        sources=[SourceReport(name="dns", title="DNS", outcome=SourceOutcome.OK)],
        scope="subset",
    )
    assert cov.verdict() is Verdict.PARTIAL
    assert cov.confidence == "medium"
    assert "were not run" in cov.headline()


def test_subset_with_a_failure_is_still_inconclusive():
    cov = CoverageReport(
        selector=Selector.parse("example.com"),
        sources=[SourceReport("dns", "DNS", SourceOutcome.OK), SourceReport("rdap", "RDAP", SourceOutcome.FAILED)],
        scope="subset",
    )
    assert cov.verdict() is Verdict.INCONCLUSIVE
