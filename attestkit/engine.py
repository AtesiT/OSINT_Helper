"""The engine: run sources, keep the truth, never collapse an unknown into a no.

Responsibilities, in order of importance:

1. Never lose an observation. Even a source that explodes contributes a
   :class:`SourceReport` with the failure classified.
2. Apply the baseline check *before* deciding that zero means nothing.
3. Attach to every finding the observations that actually produced it.
4. Produce a coverage report that is safe to paste into a document.

The runner is deliberately synchronous and dependency-free. Concurrency is a
performance feature; honesty is a correctness feature, and correctness ships
first.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Sequence

from .baseline import BaselineStore
from .context import Context
from .errors import NotFound, RateLimited, SourceFailure, UnsupportedSelector
from .models import (
    CoverageReport,
    Finding,
    Kind,
    Observation,
    Selector,
    SourceOutcome,
    SourceReport,
    Verdict,
    merge_findings,
    utcnow,
)
from .sources.base import Record, Source, SourceRun

__all__ = ["Engine", "RunResult", "Progress"]


@dataclass
class RunResult:
    selector: Selector
    findings: list[Finding]
    coverage: CoverageReport
    raw: dict[str, bytes] = field(default_factory=dict)

    @property
    def verdict(self) -> Verdict:
        return self.coverage.verdict()

    @property
    def confidence(self) -> str:
        return self.coverage.confidence

    def raw_refs(self) -> list[str]:
        """Raw evidence paths that findings point at, de-duplicated and sorted."""
        refs = {o.raw_ref for f in self.findings for o in f.observations if o.raw_ref}
        return sorted(refs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "selector": self.selector.to_dict(),
            "verdict": self.verdict.value,
            "confidence": self.confidence,
            "coverage": self.coverage.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


#: ``progress(source_name, state, message)``; state is start|ok|empty|failed|skip
Progress = Callable[[str, str, str], None]


class Engine:
    def __init__(
        self,
        sources: Sequence[Source],
        ctx: Context,
        *,
        baselines: BaselineStore | None = None,
        progress: Progress | None = None,
        clock: Callable[[], datetime] = utcnow,
        scope: str = "all",
    ) -> None:
        self.sources = list(sources)
        self.ctx = ctx
        self.baselines = baselines or BaselineStore(None)
        self.progress = progress
        self.clock = clock
        self.scope = scope
        self._last_raw: dict[str, bytes] = {}

    # ------------------------------------------------------------------ #

    def _emit(self, source: str, state: str, message: str = "") -> None:
        if self.progress:
            try:
                self.progress(source, state, message)
            except Exception:  # a broken UI must not break a run
                pass

    def run(self, selector: Selector) -> RunResult:
        started = self.clock()
        coverage = CoverageReport(selector=selector, started_at=started, scope=self.scope)
        raw_map: dict[str, bytes] = {}
        collected: list[Finding] = []

        for source in self.sources:
            report, findings, raw = self._run_one(selector, source)
            coverage.sources.append(report)
            collected.extend(findings)
            raw_map.update(raw)

        coverage.finished_at = self.clock()
        if self.baselines.path:
            try:
                self.baselines.save()
            except OSError:
                # Losing history is bad; losing a run is worse.
                pass
        findings = merge_findings(collected)
        self._last_raw = raw_map
        return RunResult(selector=selector, findings=findings, coverage=coverage, raw=raw_map)

    # ------------------------------------------------------------------ #

    def _run_one(self, selector: Selector, source: Source) -> tuple[SourceReport, list[Finding], dict[str, bytes]]:
        name = source.name
        base = SourceReport(name=name, title=source.title, outcome=SourceOutcome.SKIPPED)

        if not source.applicable(selector):
            base.note = f"does not handle {selector.kind.value} selectors"
            self._emit(name, "skip", base.note)
            return base, [], {}

        missing = source.missing_credentials(self.ctx.env)
        if missing:
            base.outcome = SourceOutcome.NO_CREDENTIALS
            base.note = "missing " + ", ".join(missing)
            self._emit(name, "skip", base.note)
            return base, [], {}

        if self.ctx.passive_only and source.active:
            base.outcome = SourceOutcome.SKIPPED
            base.note = "active source skipped (--passive-only)"
            self._emit(name, "skip", base.note)
            return base, [], {}

        self._emit(name, "start")
        out = SourceRun()
        t0 = time.monotonic()
        failure: SourceFailure | None = None
        unsupported: UnsupportedSelector | None = None
        try:
            source.run(selector, self.ctx, out)
        except UnsupportedSelector as exc:
            unsupported = exc
        except RateLimited as exc:
            failure = exc
        except SourceFailure as exc:
            failure = exc
        except Exception as exc:  # noqa: BLE001 - a plugin bug must be reported, not hidden
            failure = SourceFailure(f"source raised {type(exc).__name__}: {exc}")
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        if unsupported is not None:
            # A source that declines this selector is out of scope, not broken.
            # It must be dropped from the coverage denominator, otherwise a run
            # that was actually complete gets reported as inconclusive.
            base.outcome = SourceOutcome.SKIPPED
            base.note = str(unsupported)
            base.duration_ms = elapsed_ms
            self._emit(name, "skip", base.note)
            return base, [], {}

        baseline = self.baselines.get(name, selector.kind.value)
        prior = baseline.median
        report = SourceReport(
            name=name,
            title=source.title,
            outcome=SourceOutcome.OK,
            queries=len(out.requests),
            duration_ms=elapsed_ms,
            baseline=int(prior) if baseline.samples else None,
            note=out.note,
        )

        if isinstance(failure, NotFound):
            # "I looked and it is not there" is an answer. Report it as a real
            # negative so a nonexistent domain does not look like a broken run.
            report.outcome = SourceOutcome.EMPTY
            report.note = f"definitive negative: {failure.message}"
            report.queries = max(report.queries, 1)
            self._emit(name, "empty", report.note)
            # A real "404, not there" IS a legitimate zero, so it is recorded.
            self.baselines.record(name, selector.kind.value, 0)
            return report, [], {}

        if failure is not None:
            report.outcome = SourceOutcome.RATE_LIMITED if failure.outcome == "rate_limited" else SourceOutcome.FAILED
            report.note = failure.message
            report.findings = 0
            self._emit(name, "failed", failure.message)
            # Do NOT record a failure as a zero-yield sample. A source that was
            # unreachable tells us nothing about how many results it *would*
            # have returned; recording 0 here would poison the very baseline
            # that is supposed to detect a source silently degrading.
            return report, [], {}

        report.findings = len({(r.kind.value, r.value.lower()) for r in out.records})
        if not out.records:
            if baseline.is_anomalous(0):
                report.outcome = SourceOutcome.EMPTY_SUSPECT
                report.note = (
                    f"returned nothing while its baseline is ~{int(prior)} "
                    f"({len(baseline.samples)} prior runs) — likely degraded, not empty"
                )
                self._emit(name, "suspect", report.note)
            else:
                report.outcome = SourceOutcome.EMPTY
                self._emit(name, "empty", out.note)
            self.baselines.record(name, selector.kind.value, 0)
            return report, [], {}

        self.baselines.record(name, selector.kind.value, report.findings)
        self._emit(name, "ok", f"{report.findings} findings")

        findings, raw = self._materialise(name, selector, out)
        return report, findings, raw

    # ------------------------------------------------------------------ #

    def _materialise(self, source_name: str, selector: Selector, out: SourceRun) -> tuple[list[Finding], dict[str, bytes]]:
        raw: dict[str, bytes] = {}
        queued: list[tuple[Record, Observation]] = []

        for rec in out.records:
            if not str(rec.value).strip():
                continue
            req = out.requests[rec.request_index] if rec.request_index is not None and rec.request_index < len(out.requests) else None
            ref = None
            if req and req.raw is not None:
                digest = req.response_sha256 or "nohash"
                ref = f"raw/{source_name}/{digest}.bin"
                raw[ref] = req.raw
            obs = Observation(
                source=source_name,
                query=req.query if req else selector.value,
                outcome=SourceOutcome.OK,
                started_at=self.clock(),
                duration_ms=0,
                http_status=req.http_status if req else None,
                endpoint=req.endpoint if req else None,
                response_sha256=req.response_sha256 if req else None,
                response_bytes=req.response_bytes if req else None,
                count=1,
                note=req.note if req else "",
                raw_ref=ref,
            )
            queued.append((rec, obs))

        # Observations for one source+query are stamped once, so the report does
        # not show a hundred different timestamps for one HTTP response.
        stamp_cache: dict[str, Observation] = {}
        findings: list[Finding] = []
        for rec, obs in queued:
            key = obs.query
            if key in stamp_cache:
                obs.started_at = stamp_cache[key].started_at
                obs.duration_ms = stamp_cache[key].duration_ms
            else:
                stamp_cache[key] = obs
            kind = rec.kind if isinstance(rec.kind, Kind) else Kind(str(rec.kind))
            findings.append(
                Finding(
                    kind=kind,
                    value=str(rec.value).strip(),
                    observations=[obs],
                    label=rec.label,
                    attributes=dict(rec.attributes),
                )
            )
        return findings, raw
