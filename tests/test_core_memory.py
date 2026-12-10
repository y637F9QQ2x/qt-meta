from __future__ import annotations

import pytest

from qt_meta.core.errors import LimitError, ParseError
from qt_meta.core.memory import MemoryImage, Region


def image(**kwargs):
    regions = [Region(0x1000, bytes(range(256)) * 2, ".rodata"),
               Region(0x2000, b"\x01\x00\x00\x00\x02\x00\x00\x00" + b"abc\0" + b"\xff" * 4, ".data", writable=True),
               Region(0x3000, b"\xc3" * 16, ".text", executable=True)]
    return MemoryImage(regions, **kwargs)


def test_region_basics():
    region = Region(0x10, b"abcd")
    assert region.end == 0x14 and 0x13 in region and 0x14 not in region and "x" not in region


def test_bad_pointer_size():
    with pytest.raises(ParseError):
        MemoryImage([], ptrsize=2)


def test_geometry_and_lookup():
    img = image()
    assert img.start == 0x1000 and img.end == 0x3010
    assert img.region_at(0x1000).name == ".rodata" and img.region_at(0x0FFF) is None
    assert img.region_at(0x1200) is None and img.region_at(0x3010) is None
    assert img.is_mapped(0x2000, 16) and not img.is_mapped(0x2000, 17) and not img.is_mapped(0x5000)
    assert not img.is_mapped(0x2000, -1)
    assert img.is_executable(0x3000) and not img.is_executable(0x2000) and not img.is_executable(0x9000)
    assert img.is_writable(0x2004) and not img.is_writable(0x1000) and not img.is_writable(0x9000)
    empty = MemoryImage([])
    assert empty.start == 0 and empty.end == 0 and empty.regions == ()


def test_overlaps_are_dropped_or_trimmed():
    regions = [Region(0x100, b"a" * 0x100, "big"), Region(0x120, b"b" * 0x10, "inside"),
               Region(0x1F0, b"c" * 0x20, "tail"), Region(-8, b"x", "negative"), Region(0x500, b"", "empty")]
    img = MemoryImage(regions)
    assert [r.name for r in img.regions] == ["big", "tail"]
    assert img.regions[1].start == 0x200 and img.regions[1].data == b"c" * 0x10
    assert {r.name for r in img.dropped} == {"inside", "tail", "negative"}
    assert img.read(0x1FE, 2) == b"aa" and img.read(0x200, 2) == b"cc"


def test_reads_little_endian():
    img = image()
    assert img.read(0x1001, 3) == b"\x01\x02\x03"
    assert img.u8(0x1005) == 5 and img.u16(0x1002) == 0x0302 and img.u32(0x2000) == 1
    assert img.s32(0x2000 + 12) == -1 and img.s32(0x2000) == 1
    assert img.u64(0x2000) == 0x0000000200000001 and img.ptr(0x2000) == 0x0000000200000001
    assert img.u32s(0x2000, 2) == (1, 2) and img.ptrs(0x2000, 1) == (0x0000000200000001,)
    assert img.sptr(0x2000) == 0x0000000200000001
    assert image(ptrsize=4).sptr(0x2000 + 12) == -1
    assert image(ptrsize=4).ptr(0x2004) == 2
    assert img.span(0x3008, 100) == b"\xc3" * 8 and img.span(0x3008, -5) == b""


def test_reads_big_endian():
    img = image(big_endian=True, ptrsize=4)
    assert img.u32(0x2000) == 0x01000000 and img.u16(0x1000) == 0x0001 and img.ptr(0x2000) == 0x01000000
    assert img.ptrs(0x2000, 2) == (0x01000000, 0x02000000) and img.order == ">"


def test_read_errors():
    img = image()
    with pytest.raises(ParseError):
        img.read(0x2000, -1)
    with pytest.raises(ParseError):
        img.read(0x4000, 1)
    with pytest.raises(ParseError):
        img.read(0x200C, 8)
    with pytest.raises(ParseError):
        img.span(0x9000, 4)
    with pytest.raises(ParseError):
        img.u32s(0x2000, -1)
    with pytest.raises(ParseError):
        img.ptrs(0x2000, -1)


def test_cstring():
    img = image()
    assert img.cstring(0x2008) == b"abc"
    with pytest.raises(ParseError, match="unterminated"):
        img.cstring(0x200C)
    with pytest.raises(LimitError):
        img.cstring(0x1001, limit=4)


def test_aligned_values():
    img = image()
    region = img.region_at(0x2000)
    assert list(img.aligned_values(region, 0x2001, 0x2010)) == [(0x2008, 0x00636261 | 0xFFFFFFFF00000000)]
    assert list(img.aligned_values(region, 0x2000, 0x2004)) == []
    small = image(ptrsize=4)
    assert [a for a, _v in small.aligned_values(small.region_at(0x2000), 0, 0x9000)] == [0x2000, 0x2004, 0x2008,
                                                                                        0x200C]


def test_ranges_in():
    img = MemoryImage([Region(0x1000, b"a" * 16, "r"), Region(0x2000, b"b" * 16, "x", executable=True),
                       Region(0x3000, b"c" * 16, "hidden", readable=False)])
    assert [(r.name, lo, hi) for r, lo, hi in img.ranges_in(None)] == [("r", 0x1000, 0x1010), ("x", 0x2000, 0x2010)]
    assert [(r.name, lo, hi) for r, lo, hi in img.ranges_in([(0x1004, 0x1008), (0x1006, 0x100A), (0x2000, 0x2000)])] \
        == [("r", 0x1004, 0x100A)]
    assert [r.name for r, _lo, _hi in img.ranges_in(None, executable=False)] == ["r"]
    assert [r.name for r, _lo, _hi in img.ranges_in(None, executable=True)] == ["x"]
    assert img.ranges_in([(0x0, 0x10)]) == []
