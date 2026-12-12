"""DNS resolution source.

The only source that works with nothing but a UDP socket. It is also the best
demonstration of the project's core claim: NXDOMAIN is an *answer* (empty), a
timeout is *not* (failed), and the two must never look the same in a report.
"""

from __future__ import annotations

from typing import Any

from ..errors import SourceFailure
from ..models import Kind, Selector
from .base import Record, RequestInfo, Source, SourceRun
from .registry import register

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")

#: rcodes that mean "I answered, and the answer is: it does not exist"
_EMPTY_RCODES = {3}  # NXDOMAIN


class DnsSource(Source):
    name = "dns"
    title = "DNS records"
    description = "Authoritative-free DNS lookups (A/AAAA/MX/NS/TXT) over UDP."
    kinds = (Kind.DOMAIN,)
    typical_yield = 3

    def applicable(self, selector: Selector) -> bool:
        return selector.kind is Kind.DOMAIN

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        domain = selector.value
        answered = 0
        seen_rcode: int | None = None

        for rtype in RECORD_TYPES:
            result = ctx.resolve(domain, rtype)  # raises SourceFailure on timeout
            out.saw(
                RequestInfo(
                    query=f"{domain} {rtype}",
                    endpoint=f"udp://{ctx.dns_server}:53",
                    response_sha256=result.get("raw"),
                    response_bytes=result.get("raw_bytes"),
                    raw=result.get("wire"),
                    note=result.get("status", ""),
                )
            )
            rcode = int(result.get("rcode", 0))
            seen_rcode = rcode

            if rcode in _EMPTY_RCODES:
                # Definitive negative for this name: stop early, it is an answer.
                out.note = "NXDOMAIN — the name does not resolve"
                return
            if rcode != 0:
                raise SourceFailure(f"DNS {rtype} for {domain} returned {result.get('status')}")
            # The stub resolver in `Context.offline` answers zero records for
            # unrecorded types. Real DNS gives NXDOMAIN or NOERROR-with-answers,
            # but an empty NOERROR is legitimate too (e.g. no TXT published), so
            # keep scanning other types instead of aborting the whole sweep.

            for ans in result.get("answers", []):
                answered += 1
                if rtype == "A":
                    out.add(Record(Kind.IP, ans["value"], label=f"IPv4 of {domain}", attributes={"record": "A", "owner": domain}))
                elif rtype == "AAAA":
                    out.add(Record(Kind.IP, ans["value"], label=f"IPv6 of {domain}", attributes={"record": "AAAA", "owner": domain}))
                elif rtype == "MX":
                    host = ans["value"].split(" ", 1)[-1]
                    out.add(Record(Kind.DOMAIN, host, label=f"mail exchanger for {domain}", attributes={"record": "MX", "owner": domain}))
                elif rtype == "NS":
                    out.add(Record(Kind.DOMAIN, ans["value"], label=f"nameserver for {domain}", attributes={"record": "NS", "owner": domain}))
                elif rtype == "TXT":
                    out.add(Record(Kind.UNKNOWN, ans["value"], label=f"TXT of {domain}", attributes={"record": "TXT", "owner": domain}))
                elif rtype == "CNAME":
                    out.add(Record(Kind.DOMAIN, ans["value"], label=f"canonical name of {domain}", attributes={"record": "CNAME"}))

        if answered == 0 and seen_rcode == 0:
            out.note = "NOERROR with no records (name exists, nothing published)"


register(DnsSource)
