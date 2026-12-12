"""Exceptions used across attestkit."""

from __future__ import annotations


class AttestError(Exception):
    """Base class for all attestkit errors."""


class SourceFailure(AttestError):
    """A source could not complete its work.

    The message is written for a human reading a coverage report. ``outcome``
    lets the engine classify the failure without string matching.
    """

    def __init__(self, message: str, *, outcome: str = "failed", detail: str = ""):
        super().__init__(message)
        self.message = message
        self.outcome = outcome
        self.detail = detail


class NotFound(SourceFailure):
    """The service answered clearly: there is no such object.

    This is an *answer*, not a failure. RDAP's 404 for an unregistered domain and
    GitHub's 404 for a nonexistent user both mean "I looked, it is not there".
    Mapping them to FAILED inflates the failure count and hides a real negative;
    mapping them to EMPTY is the truthful reading, so the engine does that.
    """

    def __init__(self, message: str = "not found"):
        super().__init__(message, outcome="not_found")


class RateLimited(SourceFailure):
    def __init__(self, message: str = "rate limited by remote service", retry_after: float | None = None):
        super().__init__(message, outcome="rate_limited")
        self.retry_after = retry_after


class UnsupportedSelector(AttestError):
    """The source cannot operate on this selector kind."""


class BundleError(AttestError):
    """An evidence bundle is malformed or failed verification."""
