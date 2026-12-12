"""Core data model.

Design notes that matter for correctness:

* Time is always UTC and always rendered with a ``Z`` suffix at second or
  microsecond precision. Two runs with the same inputs must produce byte
  identical observations apart from the timestamp, which is why every other
  field is normalised (sorted, stripped, lowercased where appropriate).
* An :class:`Observation` is a record of *what actually happened when we asked*.
  It is never derived from cache and never invented by a renderer.
* ``SourceOutcome`` distinguishes "the source answered and had nothing" from
  "the source never gave us an answer". Collapsing those two is the single most
  common way OSINT tools mislead their users, so the type system forbids it.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

__all__ = [
    "Kind",
    "Selector",
    "SourceOutcome",
    "Observation",
    "Finding",
    "SourceReport",
    "CoverageReport",
    "Verdict",
    "utcnow",
    "iso",
    "fingerprint",
]


# --------------------------------------------------------------------------- #
# time helpers
# --------------------------------------------------------------------------- #


def utcnow() -> datetime:
    """Naive UTC -- deliberate, so comparisons never depend on tz-awareness."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.isoformat(timespec="seconds") + "Z"


def fingerprint(*parts: Any) -> str:
    """Stable short hash of the canonical form of ``parts``."""
    blob = json.dumps(parts, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# selector
# --------------------------------------------------------------------------- #


class Kind(str, Enum):
    DOMAIN = "domain"
    EMAIL = "email"
    USERNAME = "username"
    IP = "ip"
    ORG = "org"
    URL = "url"
    UNKNOWN = "unknown"

    def __str__(self) -> str:  # pragma: no cover - convenience only
        return self.value


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@([a-z0-9-]+\.)+[a-z]{2,}$")
_USERNAME_RE = re.compile(r"^@?[A-Za-z0-9_.-]{2,39}$")


@dataclass(frozen=True)
class Selector:
    """A normalised thing we are investigating.

    Normalisation is conservative: we lowercase domains and emails, strip a
    leading ``@`` from handles, and leave everything else untouched. Anything we
    cannot classify becomes :attr:`Kind.UNKNOWN` rather than raising, so a user
    pasting an IBAN still gets a clear "no source handles this" instead of a
    stack trace.
    """

    value: str
    kind: Kind = Kind.UNKNOWN

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", self.value.strip())

    @classmethod
    def parse(cls, raw: str, kind: str | Kind | None = None) -> "Selector":
        text = (raw or "").strip()
        if not text:
            raise ValueError("empty selector")
        if kind is not None:
            k = Kind(kind) if not isinstance(kind, Kind) else kind
            return cls(cls._normalise(text, k), k)
        return cls(cls._normalise(text, cls.detect(text)), cls.detect(text))

    @staticmethod
    def detect(text: str) -> Kind:
        lowered = text.lower()
        if lowered.startswith(("http://", "https://")):
            return Kind.URL
        if _EMAIL_RE.match(lowered):
            return Kind.EMAIL
        try:
            import ipaddress

            ipaddress.ip_address(text)
            return Kind.IP
        except ValueError:
            pass
        if _DOMAIN_RE.match(lowered):
            return Kind.DOMAIN
        if _USERNAME_RE.match(text):
            return Kind.USERNAME
        return Kind.UNKNOWN

    @staticmethod
    def _normalise(text: str, kind: Kind) -> str:
        if kind in (Kind.DOMAIN, Kind.EMAIL, Kind.USERNAME):
            text = text.lower()
        if kind is Kind.USERNAME:
            text = text.lstrip("@")
        if kind is Kind.DOMAIN:
            text = text.rstrip(".")
            if text.startswith("www.") and text.count(".") >= 2:
                text = text[4:]
        if kind is Kind.URL:
            parts = urlsplit(text)
            host = (parts.hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            return host or text
        return text

    @property
    def domain(self) -> str | None:
        """Best-effort registrable-ish domain context for pivoting."""
        if self.kind is Kind.DOMAIN:
            return self.value
        if self.kind is Kind.EMAIL:
            return self.value.split("@", 1)[1]
        if self.kind is Kind.URL:
            return self.value
        return None

    def to_dict(self) -> dict[str, str]:
        return {"value": self.value, "kind": self.kind.value}


# --------------------------------------------------------------------------- #
# source outcomes
# --------------------------------------------------------------------------- #


class SourceOutcome(str, Enum):
    OK = "ok"                    # answered, results returned
    EMPTY = "empty"              # answered honestly, zero results
    EMPTY_SUSPECT = "empty_suspect"  # answered zero, but that is anomalous
    FAILED = "failed"            # network/parse/5xx -- no answer
    RATE_LIMITED = "rate_limited"
    NO_CREDENTIALS = "no_credentials"  # source needs a key we do not have
    SKIPPED = "skipped"          # inapplicable to this selector kind
    UNSUPPORTED = "unsupported"  # source does not handle this kind at all

    @property
    def answered(self) -> bool:
        """True only when the source actually told us something."""
        return self in (SourceOutcome.OK, SourceOutcome.EMPTY, SourceOutcome.EMPTY_SUSPECT)

    @property
    def is_problem(self) -> bool:
        return self in (
            SourceOutcome.EMPTY_SUSPECT,
            SourceOutcome.FAILED,
            SourceOutcome.RATE_LIMITED,
            SourceOutcome.NO_CREDENTIALS,
        )

    def __str__(self) -> str:  # pragma: no cover
        return self.value


# --------------------------------------------------------------------------- #
# observation & finding
# --------------------------------------------------------------------------- #


@dataclass
class Observation:
    """Immutable-ish record of one query against one source.

    ``response_sha256`` hashes the raw bytes the source sent us, before any
    parsing. That is what makes a finding auditable later: re-parsing the
    archived bytes must reproduce the same findings.
    """

    source: str
    query: str
    outcome: SourceOutcome
    started_at: datetime
    duration_ms: int
    http_status: int | None = None
    endpoint: str | None = None
    response_sha256: str | None = None
    response_bytes: int | None = None
    count: int = 0
    note: str = ""
    baseline: int | None = None
    raw_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["outcome"] = self.outcome.value
        d["started_at"] = iso(self.started_at)
        return d

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Observation":
        started = d.get("started_at")
        dt = datetime.fromisoformat(str(started).replace("Z", "")) if started else utcnow()
        return cls(
            source=d["source"],
            query=d["query"],
            outcome=SourceOutcome(d["outcome"]),
            started_at=dt,
            duration_ms=int(d.get("duration_ms") or 0),
            http_status=d.get("http_status"),
            endpoint=d.get("endpoint"),
            response_sha256=d.get("response_sha256"),
            response_bytes=d.get("response_bytes"),
            count=int(d.get("count") or 0),
            note=d.get("note") or "",
            baseline=d.get("baseline"),
            raw_ref=d.get("raw_ref"),
        )


@dataclass
class Finding:
    """One asserted fact plus every observation that supports it.

    ``sources`` is deduplicated and sorted so the same fact reachable through
    two sources is one finding with two observations, not two findings. That is
    what makes the report readable and what makes "how many sources agree"
    answerable.
    """

    kind: Kind
    value: str
    observations: list[Observation] = field(default_factory=list)
    label: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def sources(self) -> list[str]:
        return sorted({o.source for o in self.observations})

    @property
    def corroboration(self) -> int:
        return len(self.sources)

    @property
    def first_seen(self) -> datetime | None:
        return min((o.started_at for o in self.observations), default=None)

    @property
    def id(self) -> str:
        return fingerprint(self.kind.value, self.value.lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind.value,
            "value": self.value,
            "label": self.label,
            "sources": self.sources,
            "corroboration": self.corroboration,
            "first_seen": iso(self.first_seen),
            "attributes": self.attributes,
            "observations": [o.to_dict() for o in self.observations],
        }


# --------------------------------------------------------------------------- #
# coverage
# --------------------------------------------------------------------------- #


@dataclass
class SourceReport:
    name: str
    title: str
    outcome: SourceOutcome
    queries: int = 0
    findings: int = 0
    duration_ms: int = 0
    baseline: int | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["outcome"] = self.outcome.value
        return d


class Verdict(str, Enum):
    """What the run is allowed to claim."""

    COMPLETE = "complete"          # every applicable source answered
    INCONCLUSIVE = "inconclusive"  # at least one applicable source did not
    PARTIAL = "partial"            # only some sources were selected on purpose
    FAILED = "failed"              # nothing answered at all


@dataclass
class CoverageReport:
    selector: Selector
    sources: list[SourceReport] = field(default_factory=list)
    started_at: datetime = field(default_factory=utcnow)
    finished_at: datetime | None = None
    #: ``"all"`` when every registered source was attempted, ``"subset"`` when
    #: the user narrowed the run with -s/-x. A full sweep of a subset is not the
    #: same claim as a full sweep of everything, and the verdict must say so.
    scope: str = "all"

    @property
    def applicable(self) -> list[SourceReport]:
        return [s for s in self.sources if s.outcome not in (SourceOutcome.SKIPPED, SourceOutcome.UNSUPPORTED)]

    @property
    def answered(self) -> list[SourceReport]:
        return [s for s in self.sources if s.outcome.answered]

    @property
    def problems(self) -> list[SourceReport]:
        return [s for s in self.sources if s.outcome.is_problem]

    @property
    def coverage(self) -> float:
        """Fraction of applicable sources that actually answered."""
        applicable = self.applicable
        if not applicable:
            return 0.0
        return len(self.answered) / len(applicable)

    def verdict(self) -> Verdict:
        if not self.applicable:
            return Verdict.FAILED
        if not self.answered:
            return Verdict.FAILED
        if len(self.answered) == len(self.applicable):
            return Verdict.PARTIAL if self.scope == "subset" else Verdict.COMPLETE
        return Verdict.INCONCLUSIVE

    @property
    def confidence(self) -> str:
        """Human label derived from coverage, never from result count."""
        c = self.coverage
        v = self.verdict()
        if v is Verdict.FAILED:
            return "none"
        if v is Verdict.INCONCLUSIVE:
            return "low" if c < 0.5 else "medium"
        if v is Verdict.PARTIAL:
            return "medium"
        return "high" if c == 1.0 else "medium"

    def headline(self) -> str:
        """One sentence that tells the truth about this run."""
        total = len(self.applicable)
        got = len(self.answered)
        if not total:
            return "No source was applicable to this selector."
        if got == total:
            if self.scope == "subset":
                return f"All {total} selected sources answered — others were not run, so absence is unproven."
            return f"All {total} applicable sources answered."
        failing = total - got
        return (
            f"{got} of {total} applicable sources answered; "
            f"{failing} did not — treat any absence as unproven."
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "selector": self.selector.to_dict(),
            "started_at": iso(self.started_at),
            "finished_at": iso(self.finished_at),
            "verdict": self.verdict().value,
            "confidence": self.confidence,
            "coverage": round(self.coverage, 4),
            "headline": self.headline(),
            "scope": self.scope,
            "sources": [s.to_dict() for s in self.sources],
        }


# --------------------------------------------------------------------------- #
# aggregation helper
# --------------------------------------------------------------------------- #


def observation_key(obs: Observation) -> tuple[str, str, str | None]:
    """Identity of an observation.

    Deliberately excludes the timestamp: two runs of the same query in the same
    second are still two observations, while the same query recorded twice by
    one source is one. The response hash is what distinguishes them.
    """
    return (obs.source, obs.query, obs.response_sha256 or obs.raw_ref)


def merge_findings(items: Iterable[Finding]) -> list[Finding]:
    """Merge findings that denote the same value, preserving every observation."""
    merged: dict[tuple[str, str], Finding] = {}
    for f in items:
        key = (f.kind.value, f.value.lower())
        if key in merged:
            existing = merged[key]
            seen = {observation_key(o) for o in existing.observations}
            for obs in f.observations:
                key = observation_key(obs)
                if key not in seen:
                    seen.add(key)
                    existing.observations.append(obs)
            for k, v in f.attributes.items():
                existing.attributes.setdefault(k, v)
            if not existing.label and f.label:
                existing.label = f.label
        else:
            merged[key] = f
    out = list(merged.values())
    out.sort(key=lambda f: (f.kind.value, f.value.lower()))
    return out
