"""Signing for evidence bundles.

Two algorithms, and the difference is always printed, never glossed over:

``ed25519``
    Needs the optional ``cryptography`` package. The public key can be handed to
    a third party, so the bundle proves *who* sealed it and that nothing changed.

``hmac-sha256``
    Always available. Proves the bundle was not modified since sealing **by
    someone holding the same key**. It does not prove authorship to anyone else,
    and the manifest says so in ``authorship_verifiable: false``.

A tool that quietly downgrades from the first to the second is worse than one
that has no signatures at all, because it manufactures false confidence.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import BundleError

__all__ = ["Signer", "Signature", "load_or_create_signer", "ED25519_AVAILABLE"]

try:  # pragma: no cover - depends on optional install
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    ED25519_AVAILABLE = True
except Exception:  # pragma: no cover
    ED25519_AVAILABLE = False


@dataclass
class Signature:
    alg: str
    value: str
    public_key: str | None = None
    key_id: str | None = None

    @property
    def authorship_verifiable(self) -> bool:
        return self.alg == "ed25519" and bool(self.public_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alg": self.alg,
            "value": self.value,
            "public_key": self.public_key,
            "key_id": self.key_id,
            "authorship_verifiable": self.authorship_verifiable,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Signature":
        return cls(alg=d["alg"], value=d["value"], public_key=d.get("public_key"), key_id=d.get("key_id"))


class Signer:
    """Holds the private material used to seal bundles."""

    def __init__(self, secret: bytes, *, alg: str | None = None, key_id: str | None = None) -> None:
        if alg is None:
            alg = "ed25519" if ED25519_AVAILABLE and len(secret) >= 32 else "hmac-sha256"
        if alg == "ed25519" and not ED25519_AVAILABLE:
            raise BundleError("ed25519 requested but the `cryptography` package is not installed")
        self.secret = secret
        self.alg = alg
        self.key_id = key_id or hashlib.sha256(secret).hexdigest()[:12]
        self._private = None
        if alg == "ed25519":
            self._private = Ed25519PrivateKey.from_private_bytes(secret[:32])

    @classmethod
    def generate(cls, alg: str | None = None) -> "Signer":
        alg = alg or ("ed25519" if ED25519_AVAILABLE else "hmac-sha256")
        return cls(secrets.token_bytes(32), alg=alg, key_id=secrets.token_hex(6))

    # ------------------------------------------------------------------ #

    def sign(self, message: bytes) -> Signature:
        if self.alg == "ed25519":
            assert self._private is not None
            sig = self._private.sign(message)
            pub = self._private.public_key().public_bytes(
                encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
            )
            return Signature(
                alg="ed25519",
                value=base64.b64encode(sig).decode(),
                public_key=base64.b64encode(pub).decode(),
                key_id=self.key_id,
            )
        mac = hmac.new(self.secret, message, hashlib.sha256).digest()
        return Signature(alg="hmac-sha256", value=base64.b64encode(mac).decode(), key_id=self.key_id)

    def verify(self, message: bytes, sig: Signature, *, public_key_b64: str | None = None) -> bool:
        try:
            if sig.alg == "ed25519":
                if not ED25519_AVAILABLE:
                    return False
                raw = base64.b64decode(sig.value)
                key = base64.b64decode(public_key_b64 or sig.public_key or "")
                Ed25519PublicKey.from_public_bytes(key).verify(raw, message)
                return True
            if sig.alg == "hmac-sha256":
                expected = hmac.new(self.secret, message, hashlib.sha256).digest()
                return hmac.compare_digest(expected, base64.b64decode(sig.value))
        except Exception:
            return False
        return False

    def private_bytes(self) -> bytes:
        if self.alg == "ed25519":
            assert self._private is not None
            return self._private.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        return self.secret


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:  # pragma: no cover - e.g. odd filesystems
        pass


def load_or_create_signer(path: str | Path, *, alg: str | None = None) -> Signer:
    """Load the local signing key, creating it on first use with mode 0600."""
    p = Path(path)
    key_file = p.with_suffix(p.suffix or ".key")
    if key_file.exists():
        data = key_file.read_bytes()
        meta = {}
        meta_file = p.with_suffix(".json")
        if meta_file.exists():
            try:
                meta = json.loads(meta_file.read_text("utf-8"))
            except json.JSONDecodeError:
                meta = {}
        return Signer(data, alg=meta.get("alg"), key_id=meta.get("key_id"))

    signer = Signer.generate(alg)
    _write_private(key_file, signer.private_bytes())
    p.with_suffix(".json").write_text(
        json.dumps({"alg": signer.alg, "key_id": signer.key_id}, indent=1), encoding="utf-8"
    )
    return signer
