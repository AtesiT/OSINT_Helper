"""Built-in sources.

Importing a submodule registers its source in
:mod:`attestkit.sources.registry`. Third parties use the same mechanism from
their own package (see :mod:`attestkit.plugins`).
"""

from __future__ import annotations

from .base import LambdaSource, Record, RequestInfo, Source, SourceRun  # noqa: F401
from .registry import all_sources, get, names, register, resolve  # noqa: F401

__all__ = [
    "Source",
    "Record",
    "RequestInfo",
    "SourceRun",
    "LambdaSource",
    "register",
    "get",
    "all_sources",
    "names",
    "resolve",
]
