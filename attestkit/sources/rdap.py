"""RDAP registration data (the modern WHOIS).

RDAP is the IETF replacement for port-43 WHOIS and, unlike WHOIS, is
unauthenticated JSON over HTTPS with a defined error model — which makes it
possible to distinguish "no such domain" (404) from "registry unavailable"
(5xx/timeout). That distinction is the whole point of this project.
"""

from __future__ import annotations

from typing import Any

from ..errors import SourceFailure
from ..models import Kind, Selector
from .base import Record, RequestInfo, Source, SourceRun
from .registry import register

RDAP = "https://rdap.org"


def _first_vcard(entity: dict) -> dict[str, str]:
    """Pull a few useful fields out of the RDAP jCard blob."""
    out: dict[str, str] = {}
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return out
    label_map = {"fn": "name", "email": "email", "tel": "phone", "org": "org", "adr": "address"}
    for item in vcard[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        key = item[0]
        if key not in label_map:
            continue
        value = item[3]
        if isinstance(value, list):
            value = " ".join(str(v) for v in value if isinstance(v, str))
        out[label_map[key]] = str(value)
    return out


class RdapSource(Source):
    name = "rdap"
    title = "RDAP / WHOIS registration"
    description = "Registrar, dates, nameservers and registrant contacts for a domain."
    kinds = (Kind.DOMAIN,)
    typical_yield = 2
    homepage = "https://rdap.org"

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        domain = selector.value
        url = f"{RDAP}/domain/{domain}"
        resp = ctx.http.get(url, headers={"Accept": "application/rdap+json"})
        out.saw(
            RequestInfo(
                query=f"domain/{domain}",
                endpoint=url,
                http_status=resp.status,
                response_sha256=resp.sha256,
                response_bytes=len(resp.body),
                raw=resp.body,
            )
        )
        data = resp.json()
        if not isinstance(data, dict):
            raise SourceFailure("RDAP returned an unexpected payload")

        out.add(
            Record(
                Kind.DOMAIN,
                data.get("ldhName", domain).lower(),
                label="registered domain",
                attributes={
                    "source": "rdap",
                    "handle": data.get("handle"),
                    "status": data.get("status"),
                },
            )
        )

        for event in data.get("events", []) or []:
            action = event.get("eventAction")
            date = event.get("eventDate")
            if action and date:
                out.add(
                    Record(
                        Kind.UNKNOWN,
                        f"{action}:{domain}",
                        label=f"{action} {date}",
                        attributes={"source": "rdap", "event": action, "date": date},
                    )
                )

        for ns in data.get("nameservers", []) or []:
            name = (ns.get("ldhName") or "").lower()
            if name:
                out.add(Record(Kind.DOMAIN, name, label="nameserver", attributes={"source": "rdap", "record": "NS"}))

        registrant_email = None
        for entity in data.get("entities", []) or []:
            roles = entity.get("roles") or []
            fields = _first_vcard(entity)
            if "registrant" in roles and fields.get("email"):
                registrant_email = fields["email"]
            if fields.get("name") and any(r in roles for r in ("registrant", "administrative")):
                out.add(
                    Record(
                        Kind.ORG,
                        fields.get("org") or fields["name"],
                        label=", ".join(roles) or "contact",
                        attributes={"source": "rdap", "roles": roles, **fields},
                    )
                )
            if fields.get("email") and "abuse" not in roles:
                out.add(
                    Record(
                        Kind.EMAIL,
                        fields["email"].lower(),
                        label=", ".join(roles) or "contact",
                        attributes={"source": "rdap", "roles": roles},
                    )
                )
        if registrant_email:
            out.note = "registrant contact published (often redacted by the registry)"


register(RdapSource)
