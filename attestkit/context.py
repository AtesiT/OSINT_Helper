"""Execution context handed to every source.

Sources receive their network stack through this object rather than importing
sockets directly. That is what makes the whole package testable offline and what
lets users route traffic through a proxy or an anonymising tunnel later without
patching source code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .net import HttpClient, dns_query

__all__ = ["Context"]


@dataclass
class Context:
    http: HttpClient
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    dns: Callable[..., dict[str, Any]] = dns_query
    dns_server: str = "8.8.8.8"
    #: source-specific options, e.g. {"github": {"org": "acme"}}
    options: Mapping[str, Any] = field(default_factory=dict)
    #: when True, sources must not send traffic to the target itself
    passive_only: bool = False
    #: wall clock, injectable for deterministic tests
    clock: Callable[[], float] | None = None

    def resolve(self, name: str, rtype: str = "A") -> dict[str, Any]:
        return self.dns(name, rtype, server=self.dns_server)

    def credential(self, var: str) -> str:
        return (self.env.get(var) or "").strip()

    def option(self, source: str, key: str, default: Any = None) -> Any:
        return (self.options.get(source) or {}).get(key, default)

    @classmethod
    def offline(cls, routes: Mapping[str, Any] | None = None, *, dns_map: Mapping[str, Any] | None = None, **kw: Any) -> "Context":
        """Context with a static transport and a stubbed DNS resolver."""
        from .net import StaticTransport

        def fake_dns(name: str, rtype: str = "A", **_k: Any) -> dict[str, Any]:
            """Faithful stub: a name that owns *some* records is not NXDOMAIN.

            Real resolvers return NXDOMAIN only when the name does not exist at
            all; a type that is merely unpublished yields NOERROR with zero
            answers. Modelling that correctly matters because the DNS source
            stops the whole sweep on NXDOMAIN.
            """
            table = dns_map or {}
            lowered = name.lower()
            key = f"{lowered}/{rtype.upper()}"
            if key in table:
                return table[key]
            owns_other_records = any(k.startswith(f"{lowered}/") for k in table)
            if owns_other_records:
                return {"status": "NOERROR", "rcode": 0, "answers": [], "raw": "0" * 64, "raw_bytes": 0, "wire": b""}
            return {"status": "NXDOMAIN", "rcode": 3, "answers": [], "raw": "0" * 64, "raw_bytes": 0, "wire": b""}

        kw.setdefault("env", {})
        kw.setdefault("dns", fake_dns)
        return cls(
            http=HttpClient(transport=StaticTransport(routes), retries=0, backoff=0),
            **kw,
        )
