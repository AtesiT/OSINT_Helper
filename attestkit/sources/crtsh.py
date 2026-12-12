"""Certificate Transparency via crt.sh.

CT logs are the highest-signal free source for subdomain discovery: every
certificate a CA issued is public. The catch that everyone hides is that crt.sh
answers slowly and drops requests under load, so a zero-result response is
frequently *not* a real zero. This source is honest about that by raising
instead of returning an empty list when the service misbehaves.
"""

from __future__ import annotations

import json
from typing import Any

from ..errors import SourceFailure
from ..models import Kind, Selector
from .base import Record, RequestInfo, Source, SourceRun
from .registry import register

CRTSH = "https://crt.sh/"


class CrtShSource(Source):
    name = "crtsh"
    title = "Certificate Transparency (crt.sh)"
    description = "Subdomains seen in public certificates for a domain."
    kinds = (Kind.DOMAIN,)
    typical_yield = 5
    homepage = CRTSH

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        domain = selector.value
        try:
            resp = ctx.http.get(
                CRTSH,
                params={"q": f"%.{domain}", "output": "json"},
                headers={"Accept": "application/json"},
            )
        except SourceFailure as exc:
            raise SourceFailure(f"crt.sh did not answer: {exc.message}") from exc

        out.saw(
            RequestInfo(
                query=f"q=%.{domain} output=json",
                endpoint=CRTSH,
                http_status=resp.status,
                response_sha256=resp.sha256,
                response_bytes=len(resp.body),
                raw=resp.body,
            )
        )

        text = resp.text.strip()
        if not text:
            # crt.sh is known to return an empty body when it is overloaded.
            raise SourceFailure("crt.sh returned an empty body — usually overload, not an absence of certificates")
        try:
            rows = json.loads(text)
        except json.JSONDecodeError as exc:
            snippet = text[:120].replace("\n", " ")
            raise SourceFailure(f"crt.sh returned non-JSON ({snippet!r}); it is often a 502 while under load") from exc
        if not isinstance(rows, list):
            raise SourceFailure("unexpected crt.sh payload shape")

        seen: set[str] = set()
        for row in rows:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.").rstrip(".")
                if not name or name in seen or not name.endswith(domain):
                    continue
                if "@" in name:
                    continue
                seen.add(name)
                out.add(
                    Record(
                        Kind.DOMAIN,
                        name,
                        label="certificate subject",
                        attributes={
                            "source": "crtsh",
                            "issuer": row.get("issuer_name", ""),
                            "not_before": row.get("not_before"),
                            "not_after": row.get("not_after"),
                        },
                    )
                )
        if not seen:
            out.note = "certificates exist but none introduced a new name"


register(CrtShSource)
