"""Yield baselines: turning "zero results" into "zero results, which is wrong".

A source that suddenly returns nothing is usually broken, not informative. This
module keeps a small local history of how many findings each source returned per
selector kind and flags runs that fall far below that history.

Three rules keep it from crying wolf:

* a baseline only applies to the same ``(source, kind)`` pair;
* it needs at least :data:`MIN_SAMPLES` prior observations;
* it only fires when a run returns **zero** while the median was meaningfully
  above zero. A drop from 40 to 12 is reported in the table but not escalated.

The store is a JSON file next to the investigation database, never a remote
service: shipping analyst query history to a server is a non-starter for this
audience.
"""

from __future__ import annotations

import json
import os
import statistics
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

__all__ = ["BaselineStore", "Baseline", "MIN_SAMPLES"]

MIN_SAMPLES = 3
#: how far below the median (in samples) a zero must be to count as anomalous
ANOMALY_FLOOR = 1.0


@dataclass
class Baseline:
    source: str
    kind: str
    samples: list[int] = field(default_factory=list)

    @property
    def median(self) -> float:
        if not self.samples:
            return 0.0
        return float(statistics.median(self.samples))

    def is_anomalous(self, count: int) -> bool:
        if len(self.samples) < MIN_SAMPLES:
            return False
        return count == 0 and self.median >= ANOMALY_FLOOR

    def to_dict(self) -> dict:
        return {"source": self.source, "kind": self.kind, "samples": self.samples}


class BaselineStore:
    """Append-only JSON history of per-source yields."""

    def __init__(self, path: str | os.PathLike[str] | None) -> None:
        self.path = Path(path) if path else None
        self._data: dict[str, Baseline] = {}
        self._load()

    @staticmethod
    def _key(source: str, kind: str) -> str:
        return f"{source}:{kind}"

    def _load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            # A corrupt baseline must never break an investigation.
            return
        for item in raw.get("baselines", []):
            try:
                b = Baseline(source=item["source"], kind=item["kind"], samples=[int(x) for x in item.get("samples", [])])
            except (KeyError, TypeError, ValueError):
                continue
            self._data[self._key(b.source, b.kind)] = b

    def get(self, source: str, kind: str) -> Baseline:
        return self._data.get(self._key(source, kind), Baseline(source, kind))

    def record(self, source: str, kind: str, count: int, *, keep: int = 50) -> None:
        key = self._key(source, kind)
        b = self._data.setdefault(key, Baseline(source, kind))
        b.samples.append(int(count))
        if len(b.samples) > keep:
            del b.samples[: len(b.samples) - keep]

    def save(self) -> None:
        if not self.path:
            return
        payload = {"version": 1, "baselines": [b.to_dict() for b in self._data.values()]}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: a crash mid-save must not truncate the history.
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".baseline-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=1, sort_keys=True)
                fh.write("\n")
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def seeds(self, items: Iterable[tuple[str, str, int]]) -> None:
        """Preload baselines, e.g. from a shipped calibration file."""
        for source, kind, count in items:
            self.record(source, kind, count)
