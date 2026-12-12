"""Decode the string tables moc emits (``qt_meta_stringdata_<Class>``).

Two formats exist:

* **Qt 5** (revisions 7 and 8): an array of ``QByteArrayData`` headers
  followed by the characters.  Each header is ``{int ref = -1; int size;
  uint alloc:31, capacityReserved:1; qptrdiff offset}`` (24 bytes on 64-bit,
  16 on 32-bit targets), and string *i* starts ``offset`` bytes after its own
  header.  The first header's offset is the size of the header array, which
  gives the string count.
* **Qt 6** (revisions 9 and later): ``uint offsetsAndSizes[2 * count]``
  followed by the characters; string *i* starts ``offsetsAndSizes[2 * i]``
  bytes after the table start and is ``offsetsAndSizes[2 * i + 1]`` bytes
  long.  The first offset is the size of the offset table (``8 * count``).

moc writes the escaped source length as the size of a string that contains
an escape sequence, so a string ends at the first NUL within its declared
size; a string with no NUL within ``size + 1`` bytes is malformed.

Every moc version packs the characters in index order, each string after
the terminator of the one before, so a table whose strings overlap is
rejected: the decoded characters of a table never exceed the bytes it
spans (corrupt or hostile offsets cannot make one table decode the same
bytes over and over).

Each string is decoded once, when its table is read; every lookup returns the
same ``str``.  An optional :class:`budget.WorkBudget` (one per analysis) is
charged one unit per decoded entry and the characters decoded, and the
offset table is read entry by entry, so a table that fails part-way costs
only what it decoded.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .budget import WorkBudget
from .errors import LimitError, ParseError
from .memory import MemoryImage

__all__ = ["MAX_STRINGS", "MAX_STRING_SIZE", "QT5", "QT6", "StringEntry", "StringTable", "read_qt5_strings",
           "read_qt6_strings", "read_strings"]

QT5 = "qt5"
QT6 = "qt6"
#: Hard caps that keep a corrupt table from causing huge reads.
MAX_STRINGS = 1 << 18
MAX_STRING_SIZE = 1 << 20


@dataclass(frozen=True)
class StringEntry:
    """One string: where its characters start, its declared size and its text."""

    address: int
    size: int
    raw: bytes
    text: str

    @property
    def end(self) -> int:
        """The address just past the string's NUL terminator."""
        return self.address + len(self.raw) + 1


@dataclass(frozen=True)
class StringTable:
    """A decoded string table at ``address`` (the ``stringdata`` pointer of the meta object)."""

    address: int
    kind: str
    entries: Tuple[StringEntry, ...]
    header_size: int

    def __len__(self) -> int:
        return len(self.entries)

    @property
    def strings(self) -> Tuple[str, ...]:
        return tuple(entry.text for entry in self.entries)

    @property
    def chars_start(self) -> int:
        """The address of the character data (the end of the header or offset array)."""
        return self.address + self.header_size

    @property
    def chars_end(self) -> int:
        """The address just past the last terminator of the character data."""
        return max((entry.end for entry in self.entries), default=self.chars_start)

    def get(self, index: int) -> str:
        if not 0 <= index < len(self.entries):
            raise ParseError(f"string index {index} is outside the table of {len(self.entries)} strings",
                             self.address)
        return self.entries[index].text

    def has(self, index: int) -> bool:
        return 0 <= index < len(self.entries)


def _terminated(image: MemoryImage, addr: int, size: int) -> bytes:
    """The bytes at ``addr`` up to the first NUL among the first ``size + 1`` bytes.

    The bytes may end with their region (the last string of a table at the
    end of a section, declared with its longer escaped size) as long as the
    terminator comes first.
    """
    if size > MAX_STRING_SIZE:
        raise LimitError(f"string of {size} bytes", addr)
    try:
        return image.cstring(addr, size)
    except LimitError:
        raise ParseError("string is not NUL-terminated within its size", addr) from None


def _entry(image: MemoryImage, index: int, start: int, size: int, previous_end: int) -> StringEntry:
    if start < previous_end:
        raise ParseError(f"string {index} overlaps the string before it", start)
    raw = _terminated(image, start, size)
    return StringEntry(start, size, raw, raw.decode("utf-8", errors="replace"))


def _take(budget: Optional[WorkBudget], kind: str, amount: int, address: int) -> None:
    if budget is not None:
        budget.take(kind, amount, address)


def read_qt6_strings(image: MemoryImage, address: int, *, max_strings: int = MAX_STRINGS,
                     budget: Optional[WorkBudget] = None) -> StringTable:
    """Decode a Qt 6 ``offsetsAndSizes`` string table at ``address`` (``budget``: see the module notes)."""
    first = image.u32(address)
    if first == 0 or first % 8:
        raise ParseError(f"first string offset {first:#x} is not the size of an offset table", address)
    count = first // 8
    if count > max_strings:
        raise LimitError(f"{count} strings", address)
    table = image.view(address, first)
    if len(table) < first:
        raise ParseError(f"read of {first} bytes outside the mapped memory", address)
    pair = struct.Struct(image.order + "II").unpack_from
    entries: List[StringEntry] = []
    end = address + first
    for index in range(count):
        _take(budget, "strings", 1, address)
        offset, size = pair(table, 8 * index)
        if offset < first:
            raise ParseError(f"string {index} starts inside the offset table", address)
        entry = _entry(image, index, address + offset, size, end)
        _take(budget, "chars", len(entry.raw), address)
        entries.append(entry)
        end = entry.end
    return StringTable(address, QT6, tuple(entries), first)


def read_qt5_strings(image: MemoryImage, address: int, *, max_strings: int = MAX_STRINGS,
                     budget: Optional[WorkBudget] = None) -> StringTable:
    """Decode a Qt 5 ``QByteArrayData`` string table at ``address`` (``budget``: see the module notes)."""
    ptr = image.ptrsize
    entry_size = 24 if ptr == 8 else 16
    offset_at = 16 if ptr == 8 else 12

    def header(index: int) -> Tuple[int, int]:
        base = address + index * entry_size
        ref, size, alloc = image.u32s(base, 3)
        if ref != 0xFFFFFFFF:
            raise ParseError(f"string {index} is not a static QByteArrayData (ref {ref:#x})", base)
        if alloc:
            raise ParseError(f"string {index} has allocated capacity", base)
        if ptr == 8 and image.u32(base + 12):
            raise ParseError(f"string {index} has non-zero padding", base)
        if size & 0x80000000:
            raise ParseError(f"string {index} has a negative size", base)
        return size, image.sptr(base + offset_at)

    _size0, first = header(0)
    if first <= 0 or first % entry_size:
        raise ParseError(f"first string offset {first:#x} is not the size of a header array", address)
    count = first // entry_size
    if count > max_strings:
        raise LimitError(f"{count} strings", address)
    chars = address + first
    entries: List[StringEntry] = []
    end = chars
    for index in range(count):
        _take(budget, "strings", 1, address)
        size, offset = header(index)
        start = address + index * entry_size + offset
        if start < chars:
            raise ParseError(f"string {index} starts inside the header array", address)
        entry = _entry(image, index, start, size, end)
        _take(budget, "chars", len(entry.raw), address)
        entries.append(entry)
        end = entry.end
    return StringTable(address, QT5, tuple(entries), first)


def read_strings(image: MemoryImage, address: int, kind: str, *, max_strings: int = MAX_STRINGS,
                 budget: Optional[WorkBudget] = None) -> StringTable:
    """Decode the string table at ``address`` in format ``kind`` (:data:`QT5` or :data:`QT6`)."""
    if kind == QT5:
        return read_qt5_strings(image, address, max_strings=max_strings, budget=budget)
    if kind == QT6:
        return read_qt6_strings(image, address, max_strings=max_strings, budget=budget)
    raise ParseError(f"unknown string table format {kind!r}", address)
