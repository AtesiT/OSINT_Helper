"""Human-facing renderers: Markdown, terminal text.

A rule that is enforced in this file: problems are rendered **above** the
findings, and the coverage banner appears in every single report, even an empty
one. If the run was inconclusive, the reader sees that before they see anything
they might mistake for the whole truth.
"""

from __future__ import annotations

from typing import Any

from .models import CoverageReport, Finding, Kind, SourceOutcome, Verdict, iso

__all__ = ["markdown", "terminal", "coverage_table", "banner"]

_ICON = {
    SourceOutcome.OK: "ok",
    SourceOutcome.EMPTY: "empty",
    SourceOutcome.EMPTY_SUSPECT: "SUSPECT",
    SourceOutcome.FAILED: "FAILED",
    SourceOutcome.RATE_LIMITED: "RATE-LIMITED",
    SourceOutcome.NO_CREDENTIALS: "no-key",
    SourceOutcome.SKIPPED: "skipped",
    SourceOutcome.UNSUPPORTED: "unsupported",
}

_VERDICT_LINE = {
    Verdict.COMPLETE: "COMPLETE — every applicable source answered, so an absence is evidence.",
    Verdict.INCONCLUSIVE: "INCONCLUSIVE — some sources did not answer; do not read silence as absence.",
    Verdict.PARTIAL: "PARTIAL — a subset of sources was run on purpose; absence is unproven.",
    Verdict.FAILED: "FAILED — no applicable source answered. Nothing here is evidence of anything.",
}


def banner(coverage: CoverageReport) -> str:
    return (
        f"VERDICT: {coverage.verdict().value.upper()}  |  "
        f"CONFIDENCE: {coverage.confidence}  |  "
        f"COVERAGE: {coverage.coverage:.0%} of applicable sources"
    )


def _clip(text: str, limit: int) -> str:
    text = (text or "").replace("\n", " ")
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "\u2026"


def _fmt_baseline(s: Any) -> str:
    if s.baseline is None:
        return "-"
    return str(s.baseline)


def coverage_table(coverage: CoverageReport, *, fmt: str = "md") -> str:
    header = ["source", "outcome", "found", "baseline", "queries", "ms", "note"]
    rows: list[list[str]] = []
    for s in coverage.sources:
        if s.outcome in (SourceOutcome.SKIPPED,) and not s.note:
            continue
        rows.append(
            [
                s.name,
                _ICON.get(s.outcome, s.outcome.value),
                str(s.findings),
                _fmt_baseline(s),
                str(s.queries),
                str(s.duration_ms),
                _clip(s.note, 70 if fmt == "text" else 160).replace("|", "\\|"),
            ]
        )
    if fmt == "md":
        out = ["| " + " | ".join(header) + " |", "|" + "|".join(["---"] * len(header)) + "|"]
        out += ["| " + " | ".join(r) + " |" for r in rows]
        return "\n".join(out)

    widths = [max(len(header[i]), max((len(r[i]) for r in rows), default=0)) for i in range(len(header))]
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(header))]
    lines.append("  ".join("-" * w for w in widths))
    for r in rows:
        lines.append("  ".join(r[i].ljust(widths[i]) for i in range(len(header))).rstrip())
    return "\n".join(lines)


def _group(findings: list[Finding]) -> dict[Kind, list[Finding]]:
    groups: dict[Kind, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.kind, []).append(f)
    return dict(sorted(groups.items(), key=lambda kv: list(Kind).index(kv[0])))


_KIND_TITLE = {
    Kind.DOMAIN: "Domains",
    Kind.EMAIL: "Email addresses",
    Kind.USERNAME: "Accounts / handles",
    Kind.IP: "IP addresses",
    Kind.ORG: "Organisations",
    Kind.URL: "URLs",
    Kind.UNKNOWN: "Other records",
}


def markdown(
    selector: Any,
    findings: list[Finding],
    coverage: CoverageReport,
    *,
    extra: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = []
    lines.append(f"# OSINT report — {selector.kind.value}: `{selector.value}`")
    lines.append("")
    lines.append(f"*Generated {iso(coverage.finished_at or coverage.started_at)} by attestkit*")
    lines.append("")
    lines.append("> " + _VERDICT_LINE[coverage.verdict()])
    lines.append(">")
    lines.append(f"> {coverage.headline()}")
    lines.append("")

    problems = coverage.problems
    if problems:
        lines.append("## Sources that did not answer")
        lines.append("")
        lines.append("These are the holes in this report. Anything they would have found is missing.")
        lines.append("")
        for s in problems:
            lines.append(f"- **{s.name}** — {_ICON.get(s.outcome, s.outcome.value)}: {s.note}")
        lines.append("")

    lines.append("## Coverage")
    lines.append("")
    lines.append(coverage_table(coverage, fmt="md"))
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("No findings. Read this together with the verdict above: ")
        if coverage.verdict() is not Verdict.COMPLETE:
            lines.append("the run was not complete, so this is **not** proof that nothing exists.")
        else:
            lines.append("every applicable source answered, so this is a real negative.")
        lines.append("")
    else:
        for kind, items in _group(findings).items():
            lines.append(f"### {_KIND_TITLE.get(kind, kind.value)}")
            lines.append("")
            lines.append("| Value | Label | Sources | Corroboration |")
            lines.append("|---|---|---|---|")
            for f in items:
                label = (f.label or "").replace("|", "\\|")
                lines.append(f"| `{f.value}` | {label} | {', '.join(f.sources)} | {f.corroboration} |")
            lines.append("")

    lines.append("## Provenance")
    lines.append("")
    lines.append("Every finding above is backed by at least one recorded request. Exact queries,")
    lines.append("HTTP status and the SHA-256 of the response body are in `report.json`.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("*attestkit reports what it observed, not what it concludes. A missing result from a")
    lines.append("failed source is a hole, never a negative.*")
    if extra:
        lines.append("")
        for k, v in extra.items():
            lines.append(f"*{k}: {v}*")
    lines.append("")
    return "\n".join(lines)


def terminal(selector: Any, findings: list[Finding], coverage: CoverageReport) -> str:
    out: list[str] = []
    out.append("")
    out.append(f"  selector   {selector.value}  ({selector.kind.value})")
    out.append(f"  {banner(coverage)}")
    worth = [s for s in coverage.sources if not (s.outcome is SourceOutcome.SKIPPED)]
    if worth:
        out.append("")
        out.append("  SOURCES")
        for s in worth:
            icon = _ICON.get(s.outcome, s.outcome.value)
            base = f" baseline~{s.baseline}" if s.baseline is not None else ""
            line = f"    {s.name:<12} {icon:<11} {s.findings:>3} found{base:<14} {s.duration_ms:>5} ms"
            out.append(line.rstrip())
            if s.note:
                out.append(f"    {'':<12} {'':<11} {_clip(s.note, 96)}")
    problems = coverage.problems
    if problems:
        out.append("")
        out.append("  ! these sources did not answer — absence is unproven:")
        for s in problems:
            out.append(f"    - {s.name}: {s.note}")
    if findings:
        out.append("")
        out.append(f"  FINDINGS ({len(findings)})")
        for kind, items in _group(findings).items():
            out.append(f"  {_KIND_TITLE.get(kind, kind.value)}:")
            for f in items[:25]:
                src = ",".join(f.sources)
                label = f"  {f.label}" if f.label else ""
                out.append(f"    {f.value:<44} [{src}]{label}")
            if len(items) > 25:
                out.append(f"    ... and {len(items) - 25} more")
    else:
        out.append("")
        if coverage.verdict() is Verdict.COMPLETE:
            out.append("  No findings — and every applicable source answered, so this is a real negative.")
        else:
            out.append("  No findings — but the run was incomplete, so this proves nothing yet.")
    out.append("")
    return "\n".join(out)
