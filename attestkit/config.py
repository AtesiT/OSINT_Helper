"""Workspace configuration.

A workspace is a directory containing ``attest.db`` (cases), ``baseline.json``
(yield history) and ``keys/``. Keeping it as a plain directory means a whole
investigation is one folder you can copy, archive or delete.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import AttestError

__all__ = ["Workspace", "load_workspace"]

DEFAULT_DIRNAME = ".attest"


@dataclass
class Workspace:
    root: Path
    config: dict[str, Any] = field(default_factory=dict)

    @property
    def db_path(self) -> Path:
        return self.root / "attest.db"

    @property
    def baseline_path(self) -> Path:
        return self.root / "baseline.json"

    @property
    def key_path(self) -> Path:
        return self.root / "keys" / "signing.key"

    @property
    def bundles_dir(self) -> Path:
        return self.root / "bundles"

    def ensure(self) -> "Workspace":
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "keys").mkdir(exist_ok=True)
        return self

    def option(self, source: str, key: str, default: Any = None) -> Any:
        return (self.config.get("sources", {}).get(source) or {}).get(key, default)

    def to_dict(self) -> dict[str, Any]:
        return {"root": str(self.root), **self.config}


def _find_upwards(start: Path) -> Path | None:
    for candidate in [start, *start.parents]:
        if (candidate / DEFAULT_DIRNAME / "attest.db").exists():
            return candidate / DEFAULT_DIRNAME
    return None


def load_workspace(path: str | os.PathLike[str] | None = None, *, create: bool = False) -> Workspace:
    """Resolve the active workspace.

    Precedence: explicit ``--workspace`` → ``ATTEST_HOME`` → nearest ``.attest/``
    upward from the cwd → ``./.attest``.
    """
    if path:
        ws = Workspace(Path(path).expanduser(), _read_config(Path(path).expanduser()))
        return ws.ensure() if create else ws

    env = os.environ.get("ATTEST_HOME")
    if env:
        root = Path(env).expanduser()
        return (Workspace(root, _read_config(root))).ensure() if create else Workspace(root, _read_config(root))

    found = _find_upwards(Path.cwd())
    if found:
        return Workspace(found, _read_config(found))
    root = Path.cwd() / DEFAULT_DIRNAME
    if create:
        return Workspace(root, _read_config(root)).ensure()
    return Workspace(root, _read_config(root))


def _read_config(root: Path) -> dict[str, Any]:
    for name in ("attest.json", "config.json"):
        p = root / name
        if p.exists():
            try:
                return json.loads(p.read_text("utf-8"))
            except json.JSONDecodeError as exc:
                raise AttestError(f"invalid config {p}: {exc}") from exc
    return {}
