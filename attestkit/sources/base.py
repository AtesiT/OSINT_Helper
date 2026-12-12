"""Source plugin contract.

A source is a small class that knows how to turn one selector into raw records
plus the request metadata needed for provenance. It does **not** decide whether
it "found nothing": it returns records, or it raises :class:`SourceFailure`.
The engine turns that into an outcome and compares it against the baseline.

That split is what keeps the coverage report honest. A source author cannot
accidentally claim success by swallowing an exception, and cannot claim success
by returning an empty list on error, because those are different code paths.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from ..models import Kind, Selector

__all__ = ["Record", "RequestInfo", "SourceRun", "Source"]


@dataclass
class Record:
    """One raw hit, before merging into findings.

    ``request_index`` points at the entry in :attr:`SourceRun.requests` whose
    response produced this record. It is what lets a finding name the exact
    request and response hash behind it, instead of a vague "from source X".
    """

    kind: Kind
    value: str
    label: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict)
    request_index: int | None = None


@dataclass
class RequestInfo:
    """What exactly we asked, and what came back (by hash, not by faith)."""

    query: str
    endpoint: str | None = None
    http_status: int | None = None
    response_sha256: str | None = None
    response_bytes: int | None = None
    raw: bytes | None = None
    note: str = ""


@dataclass
class SourceRun:
    """Mutable scratchpad a source fills while it works."""

    records: list[Record] = field(default_factory=list)
    requests: list[RequestInfo] = field(default_factory=list)
    note: str = ""

    def add(self, record: Record) -> None:
        if record.request_index is None and self.requests:
            record.request_index = len(self.requests) - 1
        self.records.append(record)

    def add_many(self, records: Iterable[Record]) -> None:
        self.records.extend(records)

    def saw(self, info: RequestInfo) -> None:
        self.requests.append(info)


class Source:
    """Base class. Subclasses declare ``name``/``title``/``kinds``."""

    name: str = ""
    title: str = ""
    #: selector kinds this source can meaningfully handle
    kinds: tuple[Kind, ...] = ()
    #: environment variables that must be present for the source to run
    credentials: tuple[str, ...] = ()
    #: how many findings a healthy run typically returns; used for the
    #: "answered zero but that is anomalous" signal. ``None`` disables it.
    typical_yield: int | None = None
    #: one-line description shown in ``attest sources``
    description: str = ""
    #: set to True for sources that touch the target directly (active recon)
    active: bool = False
    homepage: str = ""

    # -- contract ---------------------------------------------------------- #

    def applicable(self, selector: Selector) -> bool:
        return selector.kind in self.kinds

    def missing_credentials(self, env: Mapping[str, str]) -> list[str]:
        return [c for c in self.credentials if not env.get(c)]

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        """Populate ``out`` or raise :class:`SourceFailure`.

        Rises:
            SourceFailure: any condition where the source did not answer.
            UnsupportedSelector: selector is out of scope (mapped to SKIPPED).
        """
        raise NotImplementedError

    # -- metadata ---------------------------------------------------------- #

    def info(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "kinds": [k.value for k in self.kinds],
            "credentials": list(self.credentials),
            "active": self.active,
            "typical_yield": self.typical_yield,
            "description": self.description,
            "homepage": self.homepage,
        }

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Source {self.name}>"


class LambdaSource(Source):
    """Adapter so tests and users can register a source from a function."""

    def __init__(self, name: str, fn, *, kinds: tuple[Kind, ...], title: str = "", **kw: Any) -> None:
        self.name = name
        self.title = title or name
        self.kinds = kinds
        self._fn = fn
        for k, v in kw.items():
            setattr(self, k, v)

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        self._fn(selector, ctx, out)
