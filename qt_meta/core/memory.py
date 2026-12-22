"""A bounds-checked, read-only model of the mapped memory of a binary.

The analysis never sees a file format: the adapter (or a test) describes the
binary as address ranges with their bytes and permissions, plus the pointer
size and byte order.  Every read is checked and a read outside the mapped
ranges raises :class:`ParseError`, never ``IndexError`` or ``struct.error``.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

from .errors import LimitError, ParseError

__all__ = ["MAX_CSTRING", "MemoryImage", "Region"]

#: Longest C string :meth:`MemoryImage.cstring` reads by default.
MAX_CSTRING = 4096


@dataclass(frozen=True)
class Region:
    """``data`` mapped at ``start`` with its permissions (``name`` is informational)."""

    start: int
    data: bytes
    name: str = ""
    readable: bool = True
    writable: bool = False
    executable: bool = False

    @property
    def end(self) -> int:
        return self.start + len(self.data)

    def __contains__(self, addr: object) -> bool:
        return isinstance(addr, int) and self.start <= addr < self.end


class MemoryImage:
    """Non-overlapping regions sorted by address, read with one pointer size and byte order.

    Overlaps are resolved in address order: a region inside an earlier one is
    dropped, and the overlapping start of a region that extends past an
    earlier one is cut off.  Both are listed in :attr:`dropped`; the cut ones
    are also in :attr:`trimmed` with the number of bytes cut off.  Empty
    regions are ignored.
    """

    def __init__(self, regions: Iterable[Region], *, ptrsize: int = 8, big_endian: bool = False) -> None:
        if ptrsize not in (4, 8):
            raise ParseError(f"unsupported pointer size {ptrsize}")
        kept: List[Region] = []
        dropped: List[Region] = []
        trimmed: List[Tuple[Region, int]] = []
        for region in sorted((r for r in regions if r.data), key=lambda r: (r.start, -len(r.data))):
            if region.start < 0:
                dropped.append(region)
            elif kept and region.start < kept[-1].end:
                dropped.append(region)
                if region.end > kept[-1].end:
                    cut = kept[-1].end - region.start
                    trimmed.append((region, cut))
                    kept.append(Region(kept[-1].end, region.data[cut:], region.name, region.readable,
                                       region.writable, region.executable))
            else:
                kept.append(region)
        self._regions: Tuple[Region, ...] = tuple(kept)
        self._starts = [r.start for r in kept]
        self.dropped: Tuple[Region, ...] = tuple(dropped)
        self.trimmed: Tuple[Tuple[Region, int], ...] = tuple(trimmed)
        self.ptrsize = ptrsize
        self.big_endian = big_endian
        order = ">" if big_endian else "<"
        self._u16 = struct.Struct(order + "H")
        self._u32 = struct.Struct(order + "I")
        self._u64 = struct.Struct(order + "Q")
        self._ptr = self._u64 if ptrsize == 8 else self._u32
        self.order = order

    # ------------------------------------------------------------------ geometry

    @property
    def regions(self) -> Tuple[Region, ...]:
        return self._regions

    @property
    def start(self) -> int:
        return self._regions[0].start if self._regions else 0

    @property
    def end(self) -> int:
        return self._regions[-1].end if self._regions else 0

    def region_at(self, addr: int) -> Optional[Region]:
        """The region that maps ``addr`` (``None`` when it is unmapped)."""
        index = bisect.bisect_right(self._starts, addr) - 1
        if index >= 0 and addr < self._regions[index].end:
            return self._regions[index]
        return None

    def is_mapped(self, addr: int, size: int = 1) -> bool:
        """``[addr, addr + size)`` lies inside one region."""
        region = self.region_at(addr)
        return region is not None and size >= 0 and addr + size <= region.end

    def is_executable(self, addr: int) -> bool:
        region = self.region_at(addr)
        return region is not None and region.executable

    def is_writable(self, addr: int) -> bool:
        region = self.region_at(addr)
        return region is not None and region.writable

    # ------------------------------------------------------------------ reads

    def read(self, addr: int, size: int) -> bytes:
        """``size`` bytes at ``addr``; the range must lie inside one region."""
        if size < 0:
            raise ParseError(f"negative read size {size}", addr)
        region = self.region_at(addr)
        if region is None or addr + size > region.end:
            raise ParseError(f"read of {size} bytes outside the mapped memory", addr)
        offset = addr - region.start
        return region.data[offset:offset + size]

    def span(self, addr: int, limit: int) -> bytes:
        """The bytes from ``addr`` to the end of its region, at most ``limit`` of them."""
        region = self.region_at(addr)
        if region is None:
            raise ParseError("address is not mapped", addr)
        offset = addr - region.start
        return region.data[offset:offset + max(0, limit)]

    def view(self, addr: int, limit: int) -> memoryview:
        """Like :meth:`span`, but a read-only view of the region's bytes instead of a copy."""
        region = self.region_at(addr)
        if region is None:
            raise ParseError("address is not mapped", addr)
        offset = addr - region.start
        return memoryview(region.data)[offset:offset + max(0, limit)].toreadonly()

    def u8(self, addr: int) -> int:
        return self.read(addr, 1)[0]

    def u16(self, addr: int) -> int:
        return self._u16.unpack(self.read(addr, 2))[0]

    def u32(self, addr: int) -> int:
        return self._u32.unpack(self.read(addr, 4))[0]

    def s32(self, addr: int) -> int:
        value = self.u32(addr)
        return value - (1 << 32) if value & 0x80000000 else value

    def u64(self, addr: int) -> int:
        return self._u64.unpack(self.read(addr, 8))[0]

    def ptr(self, addr: int) -> int:
        return self._ptr.unpack(self.read(addr, self.ptrsize))[0]

    def sptr(self, addr: int) -> int:
        """A pointer-sized signed integer (``qptrdiff``)."""
        value = self.ptr(addr)
        bits = 8 * self.ptrsize
        return value - (1 << bits) if value >> (bits - 1) else value

    def u32s(self, addr: int, count: int) -> Tuple[int, ...]:
        if count < 0:
            raise ParseError(f"negative count {count}", addr)
        data = self.read(addr, 4 * count)
        return struct.unpack(f"{self.order}{count}I", data)

    def ptrs(self, addr: int, count: int) -> Tuple[int, ...]:
        if count < 0:
            raise ParseError(f"negative count {count}", addr)
        data = self.read(addr, self.ptrsize * count)
        return struct.unpack(f"{self.order}{count}{'Q' if self.ptrsize == 8 else 'I'}", data)

    def cstring(self, addr: int, limit: int = MAX_CSTRING) -> bytes:
        """The NUL-terminated bytes at ``addr`` (without the NUL), at most ``limit`` long.

        The terminator is searched in place, so the work and the copy are
        proportional to the string, not to ``limit``.
        """
        region = self.region_at(addr)
        if region is None:
            raise ParseError("address is not mapped", addr)
        offset = addr - region.start
        limit = max(0, limit)
        end = region.data.find(b"\0", offset, offset + limit + 1)
        if end < 0:
            if region.end - addr <= limit:
                raise ParseError("unterminated string at the end of the mapped memory", addr)
            raise LimitError(f"string longer than {limit} bytes", addr)
        return region.data[offset:end]

    # ------------------------------------------------------------------ iteration

    def aligned_values(self, region: Region, start: int, end: int) -> Iterator[Tuple[int, int]]:
        """``(address, pointer value)`` of every pointer-aligned slot of ``region`` in ``[start, end)``."""
        size = self.ptrsize
        lo = max(start, region.start)
        lo += (-lo) % size
        hi = min(end, region.end)
        if hi - lo < size:
            return
        count = (hi - lo) // size
        offset = lo - region.start
        view = memoryview(region.data)[offset:offset + count * size]
        for index, (value,) in enumerate(self._ptr.iter_unpack(view)):
            yield lo + index * size, value

    def ranges_in(self, ranges: Optional[Sequence[Tuple[int, int]]], *, executable: Optional[bool] = None,
                  ) -> List[Tuple[Region, int, int]]:
        """The parts of ``ranges`` (all memory when ``None``) inside regions, as ``(region, start, end)``.

        ``executable`` keeps only executable (True) or non-executable (False) regions.
        """
        spans = [(r.start, r.end) for r in self._regions] if ranges is None else list(ranges)
        merged: List[Tuple[int, int]] = []
        for lo, hi in sorted((lo, hi) for lo, hi in spans if hi > lo):
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        out: List[Tuple[Region, int, int]] = []
        regions = self._regions
        for lo, hi in merged:
            # the regions are sorted and disjoint: start at the last one beginning at or before ``lo``
            # and stop at the first one beginning at or after ``hi`` (O((ranges + regions) log regions))
            for index in range(max(0, bisect.bisect_right(self._starts, lo) - 1), len(regions)):
                region = regions[index]
                if region.start >= hi:
                    break
                if region.end <= lo or not region.readable:
                    continue
                if executable is not None and region.executable != executable:
                    continue
                out.append((region, max(lo, region.start), min(hi, region.end)))
        return out
