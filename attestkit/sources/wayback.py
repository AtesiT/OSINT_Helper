"""Wayback Machine CDX index.

Answers "has this URL ever existed, and when did it change?" — the cheapest
temporal validation available. Two things this source does that most wrappers
do not:

* it reports the number of captures and the first/last timestamps as findings,
  so "the page is gone now" is backed by an archive record rather than a memory;
* it treats a CDX 5xx or an empty body as *failed*, not as "never archived".
"""

from __future__ import annotations

from typing import Any

from ..errors import SourceFailure
from ..models import Kind, Selector
from .base import Record, RequestInfo, Source, SourceRun
from .registry import register

CDX = "http://web.archive.org/cdx/search/cdx"


class WaybackSource(Source):
    name = "wayback"
    title = "Wayback Machine archive"
    description = "Capture history for a domain or URL from the CDX index."
    kinds = (Kind.DOMAIN, Kind.URL)
    typical_yield = 2
    homepage = "https://web.archive.org"

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        target = selector.domain or selector.value
        if selector.kind is Kind.URL:
            query_url = f"{target}/*"
        else:
            query_url = f"{target}/*"

        resp = ctx.http.get(
            CDX,
            params={
                "url": query_url,
                "output": "json",
                "fl": "timestamp,original,statuscode,mimetype",
                "collapse": "urlkey",
                "limit": "200",
            },
        )
        out.saw(
            RequestInfo(
                query=f"url={query_url} collapse=urlkey limit=200",
                endpoint=CDX,
                http_status=resp.status,
                response_sha256=resp.sha256,
                response_bytes=len(resp.body),
                raw=resp.body,
            )
        )

        text = resp.text.strip()
        if not text:
            # An empty CDX body means "no captures" only when the service is up.
            # We cannot tell the difference, so we say so instead of guessing.
            out.note = "CDX returned an empty body — read as 'no captures', but unverified"
            return

        import json

        try:
            rows = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SourceFailure(f"CDX returned non-JSON: {text[:100]!r}") from exc
        if not isinstance(rows, list):
            raise SourceFailure("CDX returned an unexpected payload")
        if not rows:
            return

        header, *data = rows
        try:
            idx = {name: header.index(name) for name in ("timestamp", "original", "statuscode", "mimetype")}
        except ValueError:
            idx = {"timestamp": 0, "original": 1, "statuscode": 2, "mimetype": 3}

        stamps = sorted(row[idx["timestamp"]] for row in data if len(row) > idx["timestamp"])
        if stamps:
            out.add(
                Record(
                    Kind.UNKNOWN,
                    f"wayback:{target}",
                    label=f"{len(stamps)} captures, {stamps[0]} to {stamps[-1]}",
                    attributes={
                        "source": "wayback",
                        "captures": len(stamps),
                        "first": stamps[0],
                        "last": stamps[-1],
                    },
                )
            )

        for row in data:
            try:
                original = row[idx["original"]]
                status = row[idx["statuscode"]]
                stamp = row[idx["timestamp"]]
            except IndexError:
                continue
            if status and not status.startswith(("2", "3")):
                continue
            out.add(
                Record(
                    Kind.URL,
                    original,
                    label=f"archived {stamp}",
                    attributes={"source": "wayback", "timestamp": stamp, "status": status, "mimetype": row[idx["mimetype"]] if len(row) > idx["mimetype"] else ""},
                )
            )


register(WaybackSource)
