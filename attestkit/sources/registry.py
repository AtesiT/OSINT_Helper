"""Source registry.

Sources register themselves on import. Third parties can add their own with
:func:`register` and a package entry point, which keeps attestkit a platform
rather than a fixed list.
"""

from __future__ import annotations

from typing import Iterable

from .base import Source

__all__ = ["register", "get", "all_sources", "names", "resolve", "RegistryError"]

_REGISTRY: dict[str, Source] = {}


class RegistryError(Exception):
    pass


def register(source: Source | type[Source], *, replace: bool = False) -> Source:
    inst = source() if isinstance(source, type) else source
    if not inst.name:
        raise RegistryError(f"source {inst!r} has no name")
    if inst.name in _REGISTRY and not replace:
        raise RegistryError(f"source {inst.name!r} already registered")
    _REGISTRY[inst.name] = inst
    return inst


def get(name: str) -> Source:
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise RegistryError(f"unknown source {name!r}; run `attest sources`") from exc


def all_sources() -> list[Source]:
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def names() -> list[str]:
    return sorted(_REGISTRY)


def resolve(specs: Iterable[str], *, exclude: Iterable[str] = ()) -> list[Source]:
    """Turn CLI-ish names into sources.

    Recognises ``all``, ``name`` and ``!name`` exclusions. Unknown names raise
    instead of being ignored, because silently dropping a source someone asked
    for is exactly the kind of lie this project exists to avoid.
    """
    # Accept "dns,github" as well as repeated flags: both are what people type.
    expanded: list[str] = []
    for spec in specs:
        expanded.extend(part.strip() for part in str(spec).split(",") if part.strip())
    specs = expanded
    excluded = set(exclude)
    chosen: list[Source]
    if not specs or any(s == "all" for s in specs):
        chosen = all_sources()
        for s in specs:
            if s.startswith("!"):
                excluded.add(s[1:])
    else:
        chosen = []
        for s in specs:
            if s.startswith("!"):
                excluded.add(s[1:])
            else:
                chosen.append(get(s))
    out = [s for s in chosen if s.name not in excluded]
    # de-dup preserving order
    seen: set[str] = set()
    uniq: list[Source] = []
    for s in out:
        if s.name not in seen:
            seen.add(s.name)
            uniq.append(s)
    return uniq
