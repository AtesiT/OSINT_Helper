"""attestkit — local-first OSINT workspace with honest coverage and sealed evidence.

The two things this package refuses to do:

1. Report a finding without provenance. Every :class:`Finding` is backed by one
   or more :class:`Observation` records carrying the exact query, the source,
   the HTTP outcome and a hash of the bytes that produced the answer.
2. Report silence as absence. A source that failed, was rate-limited or is
   known to be degraded is never flattened into "nothing found"; it is surfaced
   in the :class:`CoverageReport` and downgrades the verdict to "inconclusive".
"""

from __future__ import annotations

__version__ = "0.1.0"

from .models import (  # noqa: F401
    CoverageReport,
    Finding,
    Kind,
    Observation,
    Selector,
    SourceOutcome,
    SourceReport,
    Verdict,
)

__all__ = [
    "__version__",
    "CoverageReport",
    "Finding",
    "Kind",
    "Observation",
    "Selector",
    "SourceOutcome",
    "SourceReport",
    "Verdict",
]
