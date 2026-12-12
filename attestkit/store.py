"""Local case store (SQLite).

One file per investigation workspace. No server, no telemetry: the database is
the deliverable as much as the reports are.

The schema stores observations *and* the raw response bytes, because a finding
you cannot re-derive from stored bytes is a claim, not evidence.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Sequence

from . import __version__
from .models import CoverageReport, Finding, iso, utcnow

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    selector TEXT NOT NULL,
    kind TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    verdict TEXT,
    confidence TEXT,
    coverage REAL,
    findings INTEGER DEFAULT 0,
    report_json TEXT,
    tool_version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    label TEXT,
    sources TEXT NOT NULL,
    corroboration INTEGER NOT NULL,
    first_seen TEXT,
    attributes TEXT
);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    finding_fp TEXT NOT NULL,
    source TEXT NOT NULL,
    query TEXT NOT NULL,
    outcome TEXT NOT NULL,
    started_at TEXT,
    duration_ms INTEGER,
    http_status INTEGER,
    endpoint TEXT,
    response_sha256 TEXT,
    response_bytes INTEGER,
    note TEXT,
    raw BLOB
);
CREATE INDEX IF NOT EXISTS idx_runs_selector ON runs(selector);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_value ON findings(value);
CREATE INDEX IF NOT EXISTS idx_obs_run ON observations(run_id);
CREATE INDEX IF NOT EXISTS idx_obs_fp ON observations(finding_fp);
"""


@dataclass
class StoredRun:
    id: int
    selector: str
    kind: str
    started_at: str
    verdict: str | None
    confidence: str | None
    coverage: float | None
    findings: int
    report: dict[str, Any] | None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "StoredRun":
        report = json.loads(row["report_json"]) if row["report_json"] else None
        return cls(
            id=row["id"],
            selector=row["selector"],
            kind=row["kind"],
            started_at=row["started_at"],
            verdict=row["verdict"],
            confidence=row["confidence"],
            coverage=row["coverage"],
            findings=row["findings"],
            report=report,
        )


class Store:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)", (str(SCHEMA_VERSION),)
        )
        self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('tool_version', ?)", (__version__,))
        self._conn.commit()

    # ------------------------------------------------------------------ #

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self._conn
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    # ------------------------------------------------------------------ #

    def save_run(self, result: Any) -> int:
        """Persist a completed :class:`~attestkit.engine.RunResult`."""
        cov: CoverageReport = result.coverage
        findings: Sequence[Finding] = result.findings
        with self.transaction() as conn:
            cur = conn.execute(
                """INSERT INTO runs(selector, kind, started_at, finished_at, verdict, confidence, coverage, findings, report_json, tool_version)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    result.selector.value,
                    result.selector.kind.value,
                    iso(cov.started_at),
                    iso(cov.finished_at),
                    cov.verdict().value,
                    cov.confidence,
                    round(cov.coverage, 4),
                    len(findings),
                    json.dumps(cov.to_dict(), ensure_ascii=False),
                    __version__,
                ),
            )
            run_id = int(cur.lastrowid)
            for f in findings:
                conn.execute(
                    """INSERT INTO findings(run_id, fingerprint, kind, value, label, sources, corroboration, first_seen, attributes)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (
                        run_id,
                        f.id,
                        f.kind.value,
                        f.value,
                        f.label,
                        json.dumps(f.sources, ensure_ascii=False),
                        f.corroboration,
                        iso(f.first_seen),
                        json.dumps(f.attributes, ensure_ascii=False, sort_keys=True),
                    ),
                )
                for obs in f.observations:
                    raw = None
                    if obs.raw_ref and obs.raw_ref in result.raw:
                        raw = result.raw[obs.raw_ref]
                    conn.execute(
                        """INSERT INTO observations(run_id, finding_fp, source, query, outcome, started_at, duration_ms,
                                                  http_status, endpoint, response_sha256, response_bytes, note, raw)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            run_id,
                            f.id,
                            obs.source,
                            obs.query,
                            obs.outcome.value,
                            iso(obs.started_at),
                            obs.duration_ms,
                            obs.http_status,
                            obs.endpoint,
                            obs.response_sha256,
                            obs.response_bytes,
                            obs.note,
                            raw,
                        ),
                    )
        return run_id

    # ------------------------------------------------------------------ #

    def runs(self, selector: str | None = None, limit: int = 20) -> list[StoredRun]:
        sql = "SELECT * FROM runs"
        params: list[Any] = []
        if selector:
            sql += " WHERE selector = ?"
            params.append(selector)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return [StoredRun.from_row(r) for r in self._conn.execute(sql, params)]

    def run(self, run_id: int) -> StoredRun | None:
        row = self._conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return StoredRun.from_row(row) if row else None

    def latest_run(self, selector: str) -> StoredRun | None:
        runs = self.runs(selector, limit=1)
        return runs[0] if runs else None

    def findings(self, run_id: int) -> list[Finding]:
        out: list[Finding] = []
        rows = self._conn.execute(
            "SELECT * FROM findings WHERE run_id = ? ORDER BY kind, value", (run_id,)
        ).fetchall()
        for row in rows:
            from .models import Kind, Observation, SourceOutcome

            obs_rows = self._conn.execute(
                "SELECT * FROM observations WHERE run_id = ? AND finding_fp = ? ORDER BY id",
                (run_id, row["fingerprint"]),
            ).fetchall()
            observations = [
                Observation(
                    source=o["source"],
                    query=o["query"],
                    outcome=SourceOutcome(o["outcome"]),
                    started_at=__import__("datetime").datetime.fromisoformat(str(o["started_at"]).replace("Z", ""))
                    if o["started_at"]
                    else utcnow(),
                    duration_ms=o["duration_ms"] or 0,
                    http_status=o["http_status"],
                    endpoint=o["endpoint"],
                    response_sha256=o["response_sha256"],
                    response_bytes=o["response_bytes"],
                    note=o["note"] or "",
                    # Reconstruct the pointer so a re-sealed bundle can find its
                    # own evidence. Dropping this silently produced bundles that
                    # declared provenance while shipping none.
                    raw_ref=(
                        f"raw/{o['source']}/{o['response_sha256'] or 'nohash'}.bin"
                        if o["raw"] is not None
                        else None
                    ),
                )
                for o in obs_rows
            ]
            out.append(
                Finding(
                    kind=Kind(row["kind"]),
                    value=row["value"],
                    observations=observations,
                    label=row["label"] or "",
                    attributes=json.loads(row["attributes"] or "{}"),
                )
            )
        return out

    def raw_blobs(self, run_id: int) -> dict[str, bytes]:
        """Re-assemble the raw response map for a stored run.

        Without this, re-sealing a stored run would silently drop the very bytes
        the bundle exists to preserve — a bundle that claims provenance but ships
        no evidence is worse than no bundle at all.
        """
        out: dict[str, bytes] = {}
        rows = self._conn.execute(
            "SELECT source, response_sha256, raw FROM observations WHERE run_id = ? AND raw IS NOT NULL",
            (run_id,),
        ).fetchall()
        for row in rows:
            digest = row["response_sha256"] or "nohash"
            out[f"raw/{row['source']}/{digest}.bin"] = row["raw"]
        return out

    def diff(self, old_run: int, new_run: int) -> dict[str, list[dict[str, Any]]]:
        """Findings that appeared or disappeared between two runs."""
        def load(run_id: int) -> dict[str, sqlite3.Row]:
            rows = self._conn.execute("SELECT * FROM findings WHERE run_id = ?", (run_id,)).fetchall()
            return {r["fingerprint"]: r for r in rows}

        old, new = load(old_run), load(new_run)
        added = [dict(new[k]) for k in new.keys() - old.keys()]
        removed = [dict(old[k]) for k in old.keys() - new.keys()]
        added.sort(key=lambda r: (r["kind"], r["value"]))
        removed.sort(key=lambda r: (r["kind"], r["value"]))
        return {"added": added, "removed": removed}

    def stats(self) -> dict[str, Any]:
        total_runs = self._conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        total_findings = self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        total_obs = self._conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        by_source = {
            row["source"]: row["n"]
            for row in self._conn.execute(
                "SELECT source, COUNT(*) AS n FROM observations GROUP BY source ORDER BY n DESC"
            )
        }
        return {
            "path": str(self.path),
            "size_bytes": self.path.stat().st_size if self.path.exists() else 0,
            "runs": total_runs,
            "findings": total_findings,
            "observations": total_obs,
            "by_source": by_source,
        }
