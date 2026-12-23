"""Exception types raised by the core parsers."""

from __future__ import annotations

from typing import Optional

__all__ = ["AnalysisCancelled", "LimitError", "ParseError"]


class ParseError(Exception):
    """Malformed, truncated or implausible input.

    This is the only exception the parsers raise for bad *data*: malformed
    input never surfaces as ``IndexError``, ``struct.error``, ``KeyError``,
    ``RecursionError`` or ``MemoryError``.  ``offset`` is the address the
    problem was detected at, when known.  ``reason`` is the check that failed
    without the values the input supplied (the search counts rejections by
    it); it defaults to ``message``.
    """

    def __init__(self, message: str, offset: Optional[int] = None, *, reason: Optional[str] = None) -> None:
        self.message = message
        self.offset = offset
        self.reason = message if reason is None else reason
        super().__init__(message if offset is None else f"{message} (at {offset:#x})")


class LimitError(ParseError):
    """A hard cap on a count, size or nesting depth was exceeded."""


class AnalysisCancelled(Exception):
    """Raised by long-running analysis when the caller asked it to stop."""
