"""Evidence bundles: a folder you can hand to someone else and still defend.

Layout::

    <name>/
      manifest.json        files, hashes, coverage, finding index, signature
      report.md            human-readable narrative
      report.json          machine-readable equivalent of report.md
      findings.csv         flat table for spreadsheets
      raw/<source>/<sha>.bin   exact bytes each source returned
      chain.jsonl          append-only log of every step, one JSON object/line
      README.txt           what this is, how to verify it, what it does not prove

Design constraints that shaped this:

* **Everything is verifiable offline.** No part of verification may need the
  network, this package's network stack, or the original analyst.
* **The manifest is canonical.** It is serialised with sorted keys and no
  insignificant whitespace before signing, so a re-serialisation cannot produce
  a different signature for the same content.
* **Raw bytes are included.** A finding without its source bytes is an opinion.
* **The README states limits.** "Proves capture, not truth" is written into the
  bundle, not just the docs.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .errors import BundleError
from .models import Finding, iso, utcnow
from .signing import Signature, Signer

__all__ = ["BundleBuilder", "VerificationResult", "verify_bundle", "MANIFEST", "canonical_json"]

MANIFEST = "manifest.json"
CHAIN = "chain.jsonl"


def canonical_json(obj: Any) -> bytes:
    """Deterministic bytes for signing: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass
class StaticRun:
    """Minimal stand-in for :class:`~attestkit.engine.RunResult`.

    Used when sealing a run that was loaded back from the case database: the
    bundle writer only needs these four attributes, and faking a full engine
    result with ``type()`` would obscure that contract.
    """

    selector: Any
    findings: list[Finding]
    coverage: Any
    raw: dict[str, bytes] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "selector": self.selector.to_dict(),
            "coverage": self.coverage.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def raw_refs(self) -> list[str]:
        """Raw file paths that findings point at, de-duplicated and sorted."""
        refs = {o.raw_ref for f in self.findings for o in f.observations if o.raw_ref}
        return sorted(refs)

@dataclass
class ChainEntry:
    seq: int
    at: str
    action: str
    detail: dict[str, Any] = field(default_factory=dict)
    prev: str | None = None
    digest: str | None = None

    def compute(self) -> "ChainEntry":
        body = {"seq": self.seq, "at": self.at, "action": self.action, "detail": self.detail, "prev": self.prev}
        self.digest = hashlib.sha256(canonical_json(body)).hexdigest()
        return self


class BundleBuilder:
    """Accumulates a bundle on disk and seals it."""

    def __init__(self, root: str | Path, *, title: str = "") -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.title = title
        self.files: dict[str, str] = {}   # relpath -> sha256
        self.entries: list[ChainEntry] = []
        self.created_at = utcnow()
        self._log("bundle.create", {"title": title, "tool": __version__})

    # ------------------------------------------------------------------ #

    def _rel(self, path: Path) -> str:
        return str(path.relative_to(self.root)).replace("\\", "/")

    def log(self, action: str, detail: dict[str, Any] | None = None) -> None:
        """Append an entry to the evidence chain."""
        self._log(action, detail)

    def _log(self, action: str, detail: dict[str, Any] | None = None) -> None:
        prev = self.entries[-1].digest if self.entries else None
        entry = ChainEntry(seq=len(self.entries), at=iso(utcnow()) or "", action=action, detail=detail or {}, prev=prev)
        entry.compute()
        self.entries.append(entry)

    def write_bytes(self, relpath: str, data: bytes, *, chain: bool = True) -> str:
        target = self.root / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        self.files[relpath] = digest
        if chain:
            self._log("file.write", {"path": relpath, "sha256": digest, "bytes": len(data)})
        return digest

    def write_text(self, relpath: str, text: str, *, chain: bool = True) -> str:
        return self.write_bytes(relpath, text.encode("utf-8"), chain=chain)

    # ------------------------------------------------------------------ #

    def finalize(self, *, signer: Signer | None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write the chain file, build and sign the manifest."""
        chain_text = "\n".join(
            json.dumps(
                {"seq": e.seq, "at": e.at, "action": e.action, "detail": e.detail, "prev": e.prev, "digest": e.digest},
                ensure_ascii=False,
            )
            for e in self.entries
        )
        if chain_text:
            chain_text += "\n"
        (self.root / CHAIN).write_bytes(chain_text.encode("utf-8"))
        chain_sha = hashlib.sha256(chain_text.encode("utf-8")).hexdigest()
        # The chain and manifest are themselves hashed in the manifest.
        self.files[CHAIN] = chain_sha

        manifest: dict[str, Any] = {
            "schema": "attestkit.bundle/1",
            "tool": {"name": "attestkit", "version": __version__},
            "created_at": iso(self.created_at),
            "title": self.title,
            "files": dict(sorted(self.files.items())),
            "chain": {"path": CHAIN, "entries": len(self.entries), "sha256": chain_sha},
        }
        if extra:
            manifest.update(extra)

        if signer is not None:
            body = canonical_json(manifest)
            manifest["signature"] = signer.sign(body).to_dict()
            manifest["integrity"] = {
                "covers": "canonical-json-of-manifest-without-signature",
                "authorship_verifiable": manifest["signature"]["authorship_verifiable"],
            }
        else:
            manifest["integrity"] = {"signed": False, "note": "sealed without a key: integrity unproven"}
        (self.root / MANIFEST).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return manifest

    # ------------------------------------------------------------------ #

    def write_reports(self, report_md: str, report_json: dict[str, Any], findings: Iterable[Finding]) -> None:
        self.write_text("report.md", report_md)
        self.write_text("report.json", json.dumps(report_json, ensure_ascii=False, indent=2) + "\n")
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["kind", "value", "label", "sources", "corroboration", "first_seen", "attributes"])
        for f in findings:
            writer.writerow(
                [
                    f.kind.value,
                    f.value,
                    f.label,
                    ";".join(f.sources),
                    f.corroboration,
                    iso(f.first_seen) or "",
                    json.dumps(f.attributes, ensure_ascii=False, sort_keys=True),
                ]
            )
        self.write_text("findings.csv", buf.getvalue())

    def write_readme(self, coverage_headline: str, verdict: str, confidence: str, signer_alg: str | None) -> None:
        alg_note = {
            "ed25519": "Bundles are signed with Ed25519. Anyone holding the public key in\nmanifest.json can prove both integrity and authorship.",
            "hmac-sha256": "Bundles are signed with HMAC-SHA256 using a key held by the author.\nThis proves the bundle was not modified after sealing. It does NOT prove\nauthorship to a third party (they would need the same secret key).",
        }.get(signer_alg or "", "This bundle is NOT signed. Integrity is unproven; treat it as a draft.")
        text = f"""attestkit evidence bundle
=========================

What this is
------------
A frozen record of one OSINT collection run, produced by attestkit {__version__}.
It contains the report, the structured data, and the exact bytes each source
returned, so the result can be re-derived later without trusting this file.

Coverage at capture time
------------------------
{coverage_headline}
Verdict: {verdict}    Confidence: {confidence}

How to verify
-------------
    python -m attestkit verify <this-directory>

Verification is offline. It recomputes SHA-256 of every file, checks the
append-only chain in chain.jsonl, and (when possible) the manifest signature.
Any mismatch is reported with the offending path.

What this proves -- and what it does not
----------------------------------------
Proves: these bytes were collected at the recorded time from the recorded
endpoint, and nothing in this bundle changed after sealing.

Does NOT prove: that a source told the truth, that a profile belongs to a real
person, or that an absence of results means an absence of facts. Coverage and
source outcomes are recorded precisely because silence often means failure
rather than innocence.

Signature
---------
{alg_note}
"""
        self.write_text("README.txt", text)

    # ------------------------------------------------------------------ #

    def zip(self, dest: str | Path) -> Path:
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(self.root.rglob("*")):
                if path.is_file():
                    zf.write(path, arcname=str(Path(self.root.name) / self._rel(path)))
        return dest


# --------------------------------------------------------------------------- #
# verification
# --------------------------------------------------------------------------- #


@dataclass
class VerificationResult:
    ok: bool
    checks: list[tuple[str, bool, str]] = field(default_factory=list)
    manifest: dict[str, Any] | None = None

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append((name, passed, detail))
        if not passed:
            self.ok = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks": [{"check": c, "passed": p, "detail": d} for c, p, d in self.checks],
        }


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_bundle(root: str | Path, *, signer: Signer | None = None) -> VerificationResult:
    """Offline verification of an evidence bundle.

    Repairs are never attempted and nothing is written: verification answers a
    question, it does not change the evidence.
    """
    root = Path(root)
    result = VerificationResult(ok=True)
    manifest_path = root / MANIFEST
    if not manifest_path.exists():
        result.add("manifest present", False, f"missing {manifest_path}")
        return result
    try:
        manifest = json.loads(manifest_path.read_text("utf-8"))
    except json.JSONDecodeError as exc:
        result.add("manifest parses", False, str(exc))
        return result
    result.manifest = manifest
    result.add("manifest present", True)

    # 1. file hashes
    files: dict[str, str] = manifest.get("files", {})
    missing: list[str] = []
    mismatched: list[str] = []
    for rel, expected in files.items():
        path = root / rel
        if not path.exists():
            missing.append(rel)
            continue
        if _hash_file(path) != expected:
            mismatched.append(rel)
    result.add("all files present", not missing, ", ".join(missing[:5]))
    result.add("all files unmodified", not mismatched, ", ".join(mismatched[:5]))

    # 2. no extra files smuggled in
    declared = set(files) | {MANIFEST}
    extras = [
        str(p.relative_to(root)).replace("\\", "/")
        for p in root.rglob("*")
        if p.is_file() and str(p.relative_to(root)).replace("\\", "/") not in declared
    ]
    result.add("no undeclared files", not extras, ", ".join(sorted(extras)[:5]))

    # 3. chain integrity
    chain_path = root / CHAIN
    if chain_path.exists():
        entries = [json.loads(line) for line in chain_path.read_text("utf-8").splitlines() if line.strip()]
        chain_ok = True
        detail = ""
        prev = None
        for i, entry in enumerate(entries):
            if entry.get("seq") != i:
                chain_ok, detail = False, f"sequence break at entry {i}"
                break
            if entry.get("prev") != prev:
                chain_ok, detail = False, f"chain link broken at entry {i}"
                break
            body = {k: entry[k] for k in ("seq", "at", "action", "detail", "prev")}
            if hashlib.sha256(canonical_json(body)).hexdigest() != entry.get("digest"):
                chain_ok, detail = False, f"entry {i} digest mismatch"
                break
            prev = entry["digest"]
        result.add("chain intact", chain_ok, detail)
        expected_chain = hashlib.sha256(chain_path.read_bytes()).hexdigest()
        result.add("chain matches manifest", expected_chain == manifest.get("chain", {}).get("sha256"))
    else:
        result.add("chain intact", False, "chain.jsonl missing")

    # 4. signature
    sig_dict = manifest.get("signature")
    body = {k: v for k, v in manifest.items() if k not in ("signature", "integrity")}
    if sig_dict:
        sig = Signature.from_dict(sig_dict)
        if sig.alg == "hmac-sha256" and signer is None:
            result.add("signature valid", False, "hmac signature present but no key supplied")
        elif signer is not None:
            result.add("signature valid", signer.verify(canonical_json(body), sig), f"{sig.alg}")
        elif sig.alg == "ed25519":
            from .signing import Signer as _S

            try:
                probe = _S(b"\x00" * 32, alg="ed25519")
            except BundleError:
                # Cannot check a signature we cannot compute. Say so in a way
                # that cannot be mistaken for "the signature is bad".
                result.add("signature valid", False, "ed25519 bundle, but `cryptography` is not installed to check it")
                return result
            ok = probe.verify(canonical_json(body), sig)
            result.add("signature valid", ok, "ed25519 (public key embedded in manifest)")
        else:
            result.add("signature valid", False, f"unknown signature algorithm {sig.alg!r}")
    else:
        result.add("signature valid", False, "bundle is unsigned")

    return result
