"""Loading third-party sources.

Two mechanisms, both explicit:

``module:Class``
    ``--source-module mypkg.mysources:Acme`` registers one class.

entry points (``attestkit.sources``)
    Any installed package can advertise sources; they are imported lazily so a
    broken third-party plugin never prevents the built-ins from working.

A plugin that fails to import produces a warning and is skipped -- but the warning
is printed, because a silently missing source is precisely the failure mode this
project exists to eliminate.
"""

from __future__ import annotations

import importlib
from typing import Iterable

from .sources.base import Source
from .sources.registry import all_sources, register

__all__ = ["load_module_spec", "load_entry_points"]


def load_module_spec(spec: str) -> Source:
    if ":" not in spec:
        raise ValueError(f"expected 'module:ClassName', got {spec!r}")
    mod_name, cls_name = spec.split(":", 1)
    module = importlib.import_module(mod_name)
    obj = getattr(module, cls_name)
    if isinstance(obj, type) and issubclass(obj, Source):
        return register(obj())
    if isinstance(obj, Source):
        return register(obj)
    raise TypeError(f"{spec} is not an attestkit Source")


def load_entry_points(group: str = "attestkit.sources") -> tuple[list[Source], list[str]]:
    """Import installed plugins. Returns (registered, warnings)."""
    found: list[Source] = []
    warnings: list[str] = []
    try:
        from importlib.metadata import entry_points

        eps = entry_points()
        if hasattr(eps, "select"):
            selected = eps.select(group=group)
        else:  # pragma: no cover - py3.9 fallback
            selected = eps.get(group, [])  # type: ignore[attr-defined]
        for ep in selected:
            try:
                obj = ep.load()
                found.append(register(obj() if isinstance(obj, type) else obj))
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"plugin {ep.name} failed to load: {exc}")
    except Exception as exc:  # pragma: no cover
        warnings.append(f"could not scan entry points: {exc}")
    return found, warnings


def ensure_builtins() -> None:
    """Import the built-in source modules so they self-register."""
    from .sources import crtsh, dns_source, github, rdap, wayback  # noqa: F401


def describe(sources: Iterable[Source] | None = None) -> list[dict]:
    return [s.info() for s in (sources if sources is not None else all_sources())]
