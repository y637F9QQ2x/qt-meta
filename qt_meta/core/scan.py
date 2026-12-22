"""Find data-array headers and the pointer slots that refer to them.

The search needs no symbols and no RTTI:

1. Every 4-byte aligned position whose 14 ints look like a
   ``QMetaObjectPrivate`` header (a known revision, small indices and counts,
   offsets that are zero exactly for empty tables, at most as many signals as
   methods, only known meta-object flags) is a candidate data array.  A
   regular expression over the raw bytes finds the shape in windows of 1 MiB,
   so a large binary is searched at C speed and cancellation is checked
   between windows.
2. One pass over the pointer-aligned slots of the data regions collects the
   slots that hold a candidate's address: each is the ``data`` field of a
   possible ``QMetaObject``, which :mod:`recover` then reads and validates.
"""

from __future__ import annotations

import re
import struct
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import constants as C
from .errors import AnalysisCancelled
from .memory import MemoryImage

__all__ = ["HEADER_BYTES", "MAX_POINTER_SLOTS", "MAX_SLOTS_PER_VALUE", "WINDOW", "find_headers", "find_pointer_slots",
           "header_pattern", "plausible_header"]

WINDOW = 1 << 20
HEADER_BYTES = 4 * C.HEADER_SIZE
#: Largest table offset (in ints) the scanner accepts; a moc data array this large is implausible.
MAX_OFFSET = 1 << 22
#: Slots kept per candidate data array (moc writes one ``QMetaObject`` per array; relocations add a few).
MAX_SLOTS_PER_VALUE = 16
#: Slots one pointer search returns at most, so a pointer spray cannot exhaust memory.
MAX_POINTER_SLOTS = 1 << 18

Cancelled = Optional[Callable[[], bool]]


def header_pattern(big_endian: bool, max_revision: int = C.MAX_KNOWN_REVISION) -> "re.Pattern[bytes]":
    """A zero-width pattern matching the byte shape of a data-array header."""
    revisions = b"[" + re.escape(bytes([C.MIN_REVISION])) + b"-" + re.escape(bytes([max_revision])) + b"]"
    if big_endian:
        body = b"\x00\x00\x00" + revisions + b"(?:\x00\x00..){11}\x00\x00\x00[\x00-\x0f]\x00\x00.."
    else:
        body = revisions + b"\x00\x00\x00(?:..\x00\x00){11}[\x00-\x0f]\x00\x00\x00..\x00\x00"
    return re.compile(b"(?=" + body + b")", re.S)


def plausible_header(header: Sequence[int]) -> bool:
    """The header ints are consistent with moc output (no strings needed)."""
    revision = header[0]
    method_size = 5 if revision < 9 else 6
    tables = ((header[2], header[3], 2), (header[4], header[5], method_size),
              (header[6], header[7], 3 if revision < 9 else 5), (header[8], header[9], 4 if revision < 8 else 5),
              (header[10], header[11], method_size))
    for count, offset, size in tables:
        if count == 0:
            if offset:
                return False
        elif offset < C.HEADER_SIZE or offset + count * size > MAX_OFFSET:
            return False
    return not header[12] & ~0x0F and header[13] <= header[4]


def _check(should_cancel: Cancelled) -> None:
    if should_cancel is not None and should_cancel():
        raise AnalysisCancelled("search cancelled")


def find_headers(image: MemoryImage, ranges: Optional[Sequence[Tuple[int, int]]] = None, *,
                 max_revision: int = C.MAX_KNOWN_REVISION, should_cancel: Cancelled = None) -> Dict[int, int]:
    """``{address: revision}`` of every plausible data-array header that starts in ``ranges``.

    ``None`` searches all memory; a header may extend past the end of its range.
    """
    pattern = header_pattern(image.big_endian, max_revision)
    unpack = struct.Struct(f"{image.order}{C.HEADER_SIZE}I").unpack_from
    found: Dict[int, int] = {}
    for region, lo, hi in image.ranges_in(ranges):
        data = region.data
        base = region.start
        end = hi - base
        pos = lo - base
        while pos < end:
            _check(should_cancel)
            stop = min(end, pos + WINDOW)
            for match in pattern.finditer(data, pos, min(len(data), stop + HEADER_BYTES)):
                offset = match.start()
                if offset >= stop:
                    break
                if (base + offset) % 4:
                    continue
                header = unpack(data, offset)
                if plausible_header(header):
                    found[base + offset] = header[0]
            pos = stop
    return found


def find_pointer_slots(image: MemoryImage, targets: Iterable[int], ranges: Optional[Sequence[Tuple[int, int]]] = None,
                       *, should_cancel: Cancelled = None, max_hits: Optional[int] = None,
                       per_value: Optional[Iterable[int]] = None, max_per_value: int = MAX_SLOTS_PER_VALUE,
                       notes: Optional[List[str]] = None) -> List[Tuple[int, int]]:
    """``(slot address, value)`` of every pointer-aligned slot in the data regions whose value is in ``targets``.

    Code regions (executable and not writable) are skipped.  A
    read-write-execute region holds data too and is searched, as is all
    memory when no region is marked as code (memory without permissions, or
    a binary whose only segment is read-write-execute).

    ``max_hits`` caps the slots returned, and each value in ``per_value``
    keeps at most ``max_per_value`` slots (moc writes one ``QMetaObject`` per
    data array), so a crafted pointer spray cannot grow the result without
    bound.  When a cap drops slots, a note is appended to ``notes``.
    """
    wanted: Set[int] = set(targets)
    if not wanted:
        return []
    limited: Set[int] = set(per_value) if per_value is not None else set()
    counts: Dict[int, int] = {}
    capped_value = False
    code_only = [r for r in image.regions if r.executable and not r.writable]
    hits: List[Tuple[int, int]] = []
    for region, lo, hi in image.ranges_in(ranges):
        if code_only and region.executable and not region.writable:
            continue
        _check(should_cancel)
        for index, (address, value) in enumerate(image.aligned_values(region, lo, hi)):
            if value in wanted:
                if value in limited:
                    seen = counts.get(value, 0)
                    if seen >= max_per_value:
                        capped_value = True
                        continue
                    counts[value] = seen + 1
                if max_hits is not None and len(hits) >= max_hits:
                    _note(notes, f"the pointer search stopped after {max_hits} matching slots; later slots were "
                                 "not tried")
                    _note_capped_value(notes, capped_value, max_per_value)
                    return hits
                hits.append((address, value))
            if not index & 0x3FFFF:
                _check(should_cancel)
    _note_capped_value(notes, capped_value, max_per_value)
    return hits


def _note_capped_value(notes: Optional[List[str]], capped_value: bool, max_per_value: int) -> None:
    if capped_value:
        _note(notes, f"some data arrays are referenced by more than {max_per_value} pointer slots; only the "
                     f"first {max_per_value} of each were tried")


def _note(notes: Optional[List[str]], text: str) -> None:
    if notes is not None and text not in notes:
        notes.append(text)
