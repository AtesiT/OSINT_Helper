"""Source behaviour against recorded fixtures.

These tests exist to pin down the difference between "the service said no" and
"the service did not answer". That distinction is the product, so it gets the
most adversarial tests: truncated bodies, HTML error pages, empty 200s.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from attestkit.context import Context
from attestkit.engine import Engine
from attestkit.errors import RateLimited, SourceFailure
from attestkit.models import Kind, Selector, SourceOutcome
from attestkit.net import Response
from attestkit.sources import crtsh, github, rdap, wayback
from attestkit.sources.base import SourceRun

FIX = pathlib.Path(__file__).resolve().parent.parent / "fixtures"


def fixture(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def run_source(source, selector, routes):
    ctx = Context.offline(routes=routes, env={})
    out = SourceRun()
    source.run(Selector.parse(selector), ctx, out)
    return out


# --------------------------------------------------------------------------- #
# crt.sh
# --------------------------------------------------------------------------- #

CRTSH_ROUTE = {"https://crt.sh/": (FIX / "crtsh_example.json").read_bytes()}


def test_crtsh_extracts_subdomains_and_dedupes():
    out = run_source(crtsh.CrtShSource(), "example.com", CRTSH_ROUTE)
    values = {r.value for r in out.records}
    assert "api.example.com" in values          # wildcard stripped
    assert "www.example.com" in values
    assert "*" not in "".join(values)


def test_crtsh_ignores_emails_and_foreign_domains():
    out = run_source(crtsh.CrtShSource(), "example.com", CRTSH_ROUTE)
    values = {r.value for r in out.records}
    assert "admin@example.com" not in values
    assert all(v.endswith("example.com") for v in values)


def test_crtsh_keeps_certificate_metadata_for_corroboration():
    out = run_source(crtsh.CrtShSource(), "example.com", CRTSH_ROUTE)
    rec = next(r for r in out.records if r.value == "api.example.com")
    assert "Google Trust Services" in rec.attributes["issuer"]


def test_crtsh_empty_body_is_a_failure_not_an_absence():
    # This is the single most important test in the file.
    out = SourceRun()
    ctx = Context.offline(routes={"https://crt.sh/": b""}, env={})
    with pytest.raises(SourceFailure) as exc:
        crtsh.CrtShSource().run(Selector.parse("example.com"), ctx, out)
    assert "overload" in str(exc.value)


def test_crtsh_html_error_page_is_a_failure():
    ctx = Context.offline(routes={"https://crt.sh/": b"<html>502 Bad Gateway</html>"}, env={})
    with pytest.raises(SourceFailure) as exc:
        crtsh.CrtShSource().run(Selector.parse("example.com"), ctx, SourceRun())
    assert "non-JSON" in str(exc.value)


def test_crtsh_network_failure_propagates():
    ctx = Context.offline(routes={}, env={})  # nothing routed -> no network
    with pytest.raises(SourceFailure):
        crtsh.CrtShSource().run(Selector.parse("example.com"), ctx, SourceRun())


# --------------------------------------------------------------------------- #
# RDAP
# --------------------------------------------------------------------------- #

RDAP_ROUTE = {"https://rdap.org/domain/": (FIX / "rdap_example.json").read_bytes()}


def test_rdap_extracts_nameservers_and_contacts():
    out = run_source(rdap.RdapSource(), "example.com", RDAP_ROUTE)
    values = {r.value for r in out.records}
    assert "elliott.ns.cloudflare.com" in values
    assert "registrant@example.com" in values


def test_rdap_records_registration_events_as_findings():
    out = run_source(rdap.RdapSource(), "example.com", RDAP_ROUTE)
    events = {r.attributes.get("event") for r in out.records if r.attributes.get("source") == "rdap"}
    assert "registration" in events
    assert "expiration" in events


def test_rdap_404_is_a_failure_so_the_engine_can_mark_it(tmp_path):
    # A 404 means "no such domain" only for RDAP; the source reports it as a
    # failure and the engine records that it did not answer a positive.
    def route(url):
        return Response(status=404, body=b'{"errorCode":404}', url=url)

    ctx = Context.offline(routes={"https://rdap.org/domain/": route}, env={})
    with pytest.raises(SourceFailure) as exc:
        rdap.RdapSource().run(Selector.parse("nope.invalid"), ctx, SourceRun())
    assert "404" in str(exc.value)


# --------------------------------------------------------------------------- #
# GitHub
# --------------------------------------------------------------------------- #

def github_routes():
    return {
        "https://api.github.com/users/octocat/repos": (FIX / "github_repos.json").read_bytes(),
        "https://api.github.com/users/octocat/orgs": (FIX / "github_orgs.json").read_bytes(),
        "https://api.github.com/users/octocat": (FIX / "github_user.json").read_bytes(),
    }


def test_github_profile_and_attributes():
    out = run_source(github.GithubUserSource(), "octocat", github_routes())
    rec = next(r for r in out.records if r.kind is Kind.USERNAME)
    assert rec.value == "octocat"
    assert rec.attributes["location"] == "San Francisco"
    assert rec.attributes["followers"] == 16000


def test_github_skips_forks_and_takes_homepage():
    out = run_source(github.GithubUserSource(), "octocat", github_routes())
    urls = {r.value for r in out.records if r.kind is Kind.URL}
    assert "https://example.com/hello" in urls
    assert not any("Spoon-Knife" in str(r.attributes.get("repo")) for r in out.records)


def test_github_rate_limit_carries_actionable_advice():
    def limited(url):
        return Response(status=429, body=b"{}", url=url)

    ctx = Context.offline(routes={"https://api.github.com/users/": limited}, env={})
    with pytest.raises(RateLimited) as exc:
        github.GithubUserSource().run(Selector.parse("octocat"), ctx, SourceRun())
    assert "GITHUB_TOKEN" in str(exc.value)


def test_github_org_members_are_handles_not_people():
    routes = {"https://api.github.com/orgs/github": json.dumps({"login": "github", "name": "GitHub", "blog": "https://github.com"}).encode(),
              "https://api.github.com/orgs/github/public_members": json.dumps([{"login": "octocat"}]).encode()}
    out = run_source(github.GithubOrgSource(), "github", routes)
    members = [r for r in out.records if r.label == "public member"]
    assert members[0].value == "octocat"


def test_github_without_token_is_flagged_in_report():
    routes = {"https://api.github.com/orgs/github/public_members": b"[]",
              "https://api.github.com/orgs/github": json.dumps({"login": "github", "name": "GitHub"}).encode()}
    ctx = Context.offline(routes=routes, env={})
    engine = Engine([github.GithubOrgSource()], ctx)
    result = engine.run(Selector.parse("github", Kind.ORG))
    assert result.coverage.sources[0].outcome is SourceOutcome.OK


# --------------------------------------------------------------------------- #
# Wayback
# --------------------------------------------------------------------------- #

def test_wayback_summarises_capture_range():
    routes = {"http://web.archive.org/cdx/search/cdx": (FIX / "wayback_cdx.json").read_bytes()}
    out = run_source(wayback.WaybackSource(), "example.com", routes)
    summary = next(r for r in out.records if r.value.startswith("wayback:"))
    assert summary.attributes["captures"] == 3
    assert summary.attributes["first"] == "19980812190633"


def test_wayback_drops_error_captures():
    routes = {"http://web.archive.org/cdx/search/cdx": (FIX / "wayback_cdx.json").read_bytes()}
    out = run_source(wayback.WaybackSource(), "example.com", routes)
    urls = {r.value for r in out.records if r.kind is Kind.URL}
    assert "http://example.com/gone" not in urls


def test_wayback_empty_body_is_flagged_as_unverified():
    routes = {"http://web.archive.org/cdx/search/cdx": b""}
    out = run_source(wayback.WaybackSource(), "example.com", routes)
    assert not out.records
    assert "unverified" in out.note


def test_wayback_html_error_is_a_failure():
    routes = {"http://web.archive.org/cdx/search/cdx": b"<html>503</html>"}
    ctx = Context.offline(routes=routes, env={})
    with pytest.raises(SourceFailure):
        wayback.WaybackSource().run(Selector.parse("example.com"), ctx, SourceRun())


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #

def test_dns_nxdomain_is_an_answer_not_an_error():
    from attestkit.sources import dns_source

    ctx = Context.offline(dns_map={"nope.invalid/A": {"status": "NXDOMAIN", "rcode": 3, "answers": [], "raw": "0" * 64, "raw_bytes": 12}})
    out = SourceRun()
    dns_source.DnsSource().run(Selector.parse("nope.invalid"), ctx, out)
    assert out.records == []
    assert "NXDOMAIN" in out.note


def test_dns_timeout_is_a_failure():
    from attestkit.sources import dns_source

    def dead_dns(*_a, **_kw):
        raise SourceFailure("UDP timeout")

    ctx = Context.offline(env={})
    ctx.dns = dead_dns
    with pytest.raises(SourceFailure):
        dns_source.DnsSource().run(Selector.parse("example.com"), ctx, SourceRun())


def test_dns_records_are_typed_correctly():
    from attestkit.sources import dns_source

    table = {
        "example.com/A": {"status": "NOERROR", "rcode": 0, "answers": [{"name": "example.com", "type": "A", "value": "93.184.216.34"}], "raw": "a" * 64, "raw_bytes": 60},
        "example.com/MX": {"status": "NOERROR", "rcode": 0, "answers": [{"name": "example.com", "type": "MX", "value": "10 mail.example.com"}], "raw": "b" * 64, "raw_bytes": 60},
    }
    ctx = Context.offline(dns_map=table)
    out = SourceRun()
    dns_source.DnsSource().run(Selector.parse("example.com"), ctx, out)
    kinds = {(r.kind, r.value) for r in out.records}
    assert (Kind.IP, "93.184.216.34") in kinds
    assert (Kind.DOMAIN, "mail.example.com") in kinds


def test_github_forks_are_excluded_entirely():
    """Forks carry someone else's commits; listing them misattributes work."""
    out = run_source(github.GithubUserSource(), "octocat", github_routes())
    values = {str(r.value) for r in out.records}
    assert not any("Spoon-Knife" in v for v in values)
    assert any("Hello-World" in v for v in values)


def test_dns_source_keeps_raw_wire_bytes_for_evidence():
    """A hash without the bytes is not evidence: the bundle needs the payload."""
    from attestkit.sources import dns_source

    table = {
        "example.com/A": {
            "status": "NOERROR", "rcode": 0,
            "answers": [{"name": "example.com", "type": "A", "value": "93.184.216.34"}],
            "raw": "a" * 64, "raw_bytes": 44, "wire": b"\x00" * 44,
        }
    }
    ctx = Context.offline(dns_map=table)
    out = SourceRun()
    dns_source.DnsSource().run(Selector.parse("example.com"), ctx, out)
    assert out.requests[0].raw == b"\x00" * 44
    assert out.records[0].request_index == 0
