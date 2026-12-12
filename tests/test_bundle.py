"""Evidence bundle tests.

The bundle is the part a journalist hands to a lawyer, so the tests are written
from an adversary's point of view: tamper with a file, delete one, add one,
rewrite the chain, swap the signature. Every case must fail loudly.
"""

from __future__ import annotations

import json

import pytest

from attestkit.bundle import BundleBuilder, canonical_json, verify_bundle
from attestkit.models import Finding, Kind, Selector
from attestkit.signing import ED25519_AVAILABLE, Signer
from attestkit.render import markdown
from attestkit.models import CoverageReport, SourceReport, SourceOutcome, utcnow


@pytest.fixture()
def signer():
    return Signer.generate("hmac-sha256")


@pytest.fixture()
def ed_signer():
    if not ED25519_AVAILABLE:
        pytest.skip("cryptography not installed")
    return Signer.generate("ed25519")


def make_bundle(root, signer, *, tamper=None):
    from attestkit.models import Observation

    obs = Observation(source="dns", query="example.com A", outcome=SourceOutcome.OK, started_at=utcnow(), duration_ms=3)
    finding = Finding(Kind.IP, "93.184.216.34", [obs], label="IPv4")
    cov = CoverageReport(
        selector=Selector.parse("example.com"),
        sources=[SourceReport(name="dns", title="DNS", outcome=SourceOutcome.OK, findings=1)],
    )
    cov.finished_at = utcnow()

    b = BundleBuilder(root, title="domain: example.com")
    b.write_reports(markdown(Selector.parse("example.com"), [finding], cov), {"findings": []}, [finding])
    b.write_bytes("raw/dns/abc.bin", b'{"answer":"93.184.216.34"}')
    b.write_readme(cov.headline(), cov.verdict().value, cov.confidence, signer.alg if signer else None)
    b.finalize(signer=signer, extra={"selector": {"value": "example.com"}})
    if tamper:
        tamper(root)
    return root


# --------------------------------------------------------------------------- #
# happy path
# --------------------------------------------------------------------------- #


def test_clean_bundle_verifies(tmp_path, signer):
    root = make_bundle(tmp_path / "b", signer)
    res = verify_bundle(root, signer=signer)
    assert res.ok, res.to_dict()
    assert all(passed for _n, passed, _d in res.checks)


def test_manifest_declares_every_file(tmp_path, signer):
    root = make_bundle(tmp_path / "b", signer)
    manifest = json.loads((root / "manifest.json").read_text())
    on_disk = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}
    assert on_disk - {"manifest.json"} == set(manifest["files"])


def test_readme_states_what_is_not_proven(tmp_path, signer):
    root = make_bundle(tmp_path / "b", signer)
    text = (root / "README.txt").read_text()
    assert "Does NOT prove" in text
    assert "HMAC" in text  # signing tier is disclosed, not hidden


# --------------------------------------------------------------------------- #
# tampering
# --------------------------------------------------------------------------- #


def test_modified_report_fails(tmp_path, signer):
    def tamper(root):
        p = root / "report.md"
        p.write_text(p.read_text().replace("93.184.216.34", "6.6.6.6"))

    res = verify_bundle(make_bundle(tmp_path / "b", signer, tamper=tamper), signer=signer)
    assert not res.ok
    check = {c: p for c, p, _d in res.checks}
    assert check["all files unmodified"] is False


def test_modified_raw_response_fails(tmp_path, signer):
    def tamper(root):
        (root / "raw/dns/abc.bin").write_bytes(b'{"answer":"evil"}')

    res = verify_bundle(make_bundle(tmp_path / "b", signer, tamper=tamper), signer=signer)
    assert not res.ok


def test_deleted_file_fails(tmp_path, signer):
    def tamper(root):
        (root / "findings.csv").unlink()

    res = verify_bundle(make_bundle(tmp_path / "b", signer, tamper=tamper), signer=signer)
    check = {c: p for c, p, _d in res.checks}
    assert check["all files present"] is False


def test_smuggled_extra_file_fails(tmp_path, signer):
    def tamper(root):
        (root / "extra.txt").write_text("planted")

    res = verify_bundle(make_bundle(tmp_path / "b", signer, tamper=tamper), signer=signer)
    check = {c: p for c, p, _d in res.checks}
    assert check["no undeclared files"] is False
    assert "extra.txt" in dict((c, d) for c, _p, d in res.checks)["no undeclared files"]


def test_edited_chain_entry_fails(tmp_path, signer):
    def tamper(root):
        lines = (root / "chain.jsonl").read_text().splitlines()
        entry = json.loads(lines[0])
        entry["action"] = "nothing.to.see"
        lines[0] = json.dumps(entry)
        (root / "chain.jsonl").write_text("\n".join(lines) + "\n")

    res = verify_bundle(make_bundle(tmp_path / "b", signer, tamper=tamper), signer=signer)
    assert not res.ok
    check = {c: p for c, p, _d in res.checks}
    assert check["chain intact"] is False


def test_forged_manifest_signature_fails(tmp_path, signer):
    def tamper(root):
        m = json.loads((root / "manifest.json").read_text())
        m["signature"]["value"] = "AAAA" + m["signature"]["value"][4:]
        (root / "manifest.json").write_text(json.dumps(m))

    res = verify_bundle(make_bundle(tmp_path / "b", signer, tamper=tamper), signer=signer)
    assert not res.ok


def test_manifest_without_signature_is_not_accepted(tmp_path):
    def tamper(root):
        m = json.loads((root / "manifest.json").read_text())
        m.pop("signature", None)
        (root / "manifest.json").write_text(json.dumps(m))

    res = verify_bundle(make_bundle(tmp_path / "b", Signer.generate("hmac-sha256"), tamper=tamper))
    assert not res.ok
    check = {c: p for c, p, _d in res.checks}
    assert check["signature valid"] is False


def test_missing_manifest(tmp_path):
    res = verify_bundle(tmp_path / "nope")
    assert not res.ok


# --------------------------------------------------------------------------- #
# signing tiers
# --------------------------------------------------------------------------- #


def test_hmac_bundle_needs_the_key_to_verify(tmp_path, signer):
    root = make_bundle(tmp_path / "b", signer)
    no_key = verify_bundle(root)
    check = {c: p for c, p, _d in no_key.checks}
    assert check["signature valid"] is False
    assert "no key" in dict((c, d) for c, _p, d in no_key.checks)["signature valid"]


def test_hmac_does_not_claim_authorship(tmp_path, signer):
    root = make_bundle(tmp_path / "b", signer)
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["signature"]["authorship_verifiable"] is False
    assert manifest["integrity"]["authorship_verifiable"] is False


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="needs cryptography")
def test_ed25519_verifies_without_any_secret(tmp_path, ed_signer):
    root = make_bundle(tmp_path / "b", ed_signer)
    res = verify_bundle(root)  # no key supplied on purpose
    assert res.ok, res.to_dict()
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["signature"]["authorship_verifiable"] is True


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="needs cryptography")
def test_ed25519_rejects_foreign_public_key(tmp_path, ed_signer):
    def tamper(root):
        m = json.loads((root / "manifest.json").read_text())
        m["signature"]["public_key"] = Signer.generate("ed25519").sign(b"x").public_key
        (root / "manifest.json").write_text(json.dumps(m))

    res = verify_bundle(make_bundle(tmp_path / "b2", ed_signer, tamper=tamper))
    assert not res.ok


def test_canonical_json_is_stable():
    a = canonical_json({"b": 1, "a": [2, 3], "c": "й"})
    b = canonical_json({"c": "й", "a": [2, 3], "b": 1})
    assert a == b
    assert b" " not in a  # no insignificant whitespace


def test_unsigned_bundle_verifies_integrity_but_says_so(tmp_path):
    root = make_bundle(tmp_path / "b", None)
    res = verify_bundle(root)
    check = {c: p for c, p, _d in res.checks}
    assert check["all files unmodified"] is True
    assert check["signature valid"] is False


def test_zip_roundtrip(tmp_path, signer):
    import zipfile

    root = make_bundle(tmp_path / "b", signer)
    z = BundleBuilder(root).zip(tmp_path / "b.zip")
    with zipfile.ZipFile(z) as zf:
        names = zf.namelist()
    assert any(n.endswith("manifest.json") for n in names)
    assert any(n.endswith("chain.jsonl") for n in names)


def test_bundle_from_stored_run_includes_raw_evidence(tmp_path):
    """End-to-end: save a run, seal from the database, verify evidence is inside."""
    from attestkit.context import Context
    from attestkit.engine import Engine
    from attestkit.models import Kind, Selector
    from attestkit.sources.base import LambdaSource, Record, RequestInfo
    from attestkit.store import Store

    def run(sel, ctx, out):
        out.saw(RequestInfo(query="q", endpoint="http://x", response_sha256="deadbeef", raw=b'{"proof":1}'))
        out.add(Record(Kind.DOMAIN, "a.example.com"))

    ctx = Context.offline(env={})
    result = Engine([LambdaSource("s", run, kinds=(Kind.DOMAIN,))], ctx).run(Selector.parse("example.com"))
    with Store(tmp_path / "a.db") as store:
        run_id = store.save_run(result)
        findings = store.findings(run_id)
        blobs = store.raw_blobs(run_id)

    from attestkit.bundle import StaticRun
    from attestkit.models import CoverageReport, SourceOutcome, SourceReport
    cov = CoverageReport(selector=Selector.parse("example.com"),
                         sources=[SourceReport("s", "t", SourceOutcome.OK)])
    sealed = StaticRun(selector=cov.selector, findings=findings, coverage=cov, raw=blobs)
    assert sealed.raw_refs() == ["raw/s/deadbeef.bin"]
    assert sealed.raw[sealed.raw_refs()[0]] == b'{"proof":1}'
