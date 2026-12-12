"""The work budget one analysis shares across every meta object it decodes.

Each string table and data array is bounded on its own (:mod:`strings`,
:mod:`moc`), but a crafted binary can hold many candidates that each stay
within those bounds: thousands of data-array headers sharing one huge method
table, or string tables at many addresses that reuse one offset array.  A
:class:`WorkBudget` caps the total work of one analysis: the data-array ints
charged, the string-table entries decoded and the characters decoded or
referenced.  Once one counter is spent, every later request fails with
:class:`LimitError`, so the analysis keeps what it decoded before and stops
decoding new candidates.
"""

from __future__ import annotations

from typing import Optional

from .errors import LimitError

__all__ = ["MAX_WORK_CHARS", "MAX_WORK_INTS", "MAX_WORK_STRINGS", "WorkBudget"]

#: Data-array ints one analysis may decode (16 MiB of data arrays, far above what statically linked
#: Qt applications carry).
MAX_WORK_INTS = 1 << 22
#: String-table entries one analysis may decode.
MAX_WORK_STRINGS = 1 << 22
#: Characters one analysis may decode from string tables and reference from data arrays.
MAX_WORK_CHARS = 1 << 27
#: The counters of a budget.
KINDS = ("ints", "strings", "chars")


class WorkBudget:
    """Counters of the work left; ``spent`` names the first counter that ran out (``None`` before)."""

    def __init__(self, ints: Optional[int] = None, strings: Optional[int] = None,
                 chars: Optional[int] = None) -> None:
        self.ints = MAX_WORK_INTS if ints is None else ints
        self.strings = MAX_WORK_STRINGS if strings is None else strings
        self.chars = MAX_WORK_CHARS if chars is None else chars
        self.spent: Optional[str] = None

    def take(self, kind: str, amount: int, offset: Optional[int] = None) -> None:
        """Account for ``amount`` units of ``kind``; raises :class:`LimitError` once the budget is spent.

        A request that would overdraw a counter is refused and spends the
        whole budget: every later request fails too, whatever its kind.
        """
        if kind not in KINDS:
            raise ValueError(f"unknown budget counter {kind!r}")
        left = getattr(self, kind) - amount
        if self.spent is None and left < 0:
            self.spent = kind
        if self.spent is not None:
            raise LimitError(f"the analysis work budget for {self.spent} is spent", offset)
        setattr(self, kind, left)
