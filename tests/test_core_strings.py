from __future__ import annotations

import struct

import pytest

from qt_meta.core.errors import LimitError, ParseError
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.strings import QT5, QT6, read_qt5_strings, read_qt6_strings, read_strings

from mocgen import string_table

BASE = 0x4000


def make(blob: bytes, *, ptrsize: int = 8, big: bool = False) -> MemoryImage:
    return MemoryImage([Region(BASE, blob + b"\0" * 8)], ptrsize=ptrsize, big_endian=big)


@pytest.mark.parametrize("big", [False, True])
def test_qt6_table(big):
    blob = string_table(["Counter", "valueChanged", "", "n\xe9w"], False, 8, big)
    table = read_qt6_strings(make(blob, big=big), BASE)
    assert table.kind == QT6 and len(table) == 4
    assert table.strings == ("Counter", "valueChanged", "", "n\xe9w")
    assert table.header_size == 32 and table.chars_start == BASE + 32
    assert table.chars_end == BASE + len(blob)
    assert table.get(1) == "valueChanged" and table.has(3) and not table.has(4) and not table.has(-1)
    assert table.entries[0].address == BASE + 32 and table.entries[0].size == 7
    with pytest.raises(ParseError, match="outside the table"):
        table.get(4)


def test_qt6_escaped_size_ends_at_the_first_nul():
    blob = string_table(["say \"hi\""], False, 8, False, sizes={0: 10})
    assert read_qt6_strings(make(blob), BASE).strings == ('say "hi"',)


def test_qt6_errors():
    with pytest.raises(ParseError, match="offset table"):
        read_qt6_strings(make(struct.pack("<II", 0, 0)), BASE)
    with pytest.raises(ParseError, match="offset table"):
        read_qt6_strings(make(struct.pack("<II", 12, 0)), BASE)
    with pytest.raises(LimitError):
        read_qt6_strings(make(struct.pack("<II", 8 * 50, 0)), BASE, max_strings=10)
    with pytest.raises(ParseError, match="inside the offset table"):
        read_qt6_strings(make(struct.pack("<IIII", 16, 1, 4, 1) + b"a\0b\0"), BASE)
    with pytest.raises(ParseError, match="NUL"):
        read_qt6_strings(make(struct.pack("<II", 8, 3) + b"abcdefgh"), BASE)
    with pytest.raises(LimitError):
        read_qt6_strings(make(struct.pack("<II", 8, 1 << 21) + b"a\0"), BASE)
    with pytest.raises(ParseError):
        read_qt6_strings(make(struct.pack("<II", 8 * 1000, 0)), BASE)


@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True), (4, True)])
def test_qt5_table(ptrsize, big):
    blob = string_table(["Counter", "", "setValue"], True, ptrsize, big)
    table = read_qt5_strings(make(blob, ptrsize=ptrsize, big=big), BASE)
    assert table.kind == QT5 and table.strings == ("Counter", "", "setValue")
    assert table.header_size == 3 * (24 if ptrsize == 8 else 16)


def _qt5_entry(ref=-1, size=1, alloc=0, pad=0, offset=24):
    return struct.pack("<iiIIq", ref, size, alloc, pad, offset)


def test_qt5_errors():
    good_tail = b"a\0"
    with pytest.raises(ParseError, match="static"):
        read_qt5_strings(make(_qt5_entry(ref=1) + good_tail), BASE)
    with pytest.raises(ParseError, match="allocated"):
        read_qt5_strings(make(_qt5_entry(alloc=4) + good_tail), BASE)
    with pytest.raises(ParseError, match="padding"):
        read_qt5_strings(make(_qt5_entry(pad=1) + good_tail), BASE)
    with pytest.raises(ParseError, match="negative size"):
        read_qt5_strings(make(_qt5_entry(size=-2) + good_tail), BASE)
    with pytest.raises(ParseError, match="header array"):
        read_qt5_strings(make(_qt5_entry(offset=0) + good_tail), BASE)
    with pytest.raises(ParseError, match="header array"):
        read_qt5_strings(make(_qt5_entry(offset=25) + good_tail), BASE)
    with pytest.raises(LimitError):
        read_qt5_strings(make(_qt5_entry(offset=24 * 100) + good_tail), BASE, max_strings=10)
    second = _qt5_entry(offset=48) + _qt5_entry(offset=-8)
    with pytest.raises(ParseError, match="inside the header"):
        read_qt5_strings(make(second + b"a\0b\0"), BASE)


def test_dispatch():
    blob6 = string_table(["A"], False, 8, False)
    blob5 = string_table(["A"], True, 8, False)
    assert read_strings(make(blob6), BASE, QT6).strings == ("A",)
    assert read_strings(make(blob5), BASE, QT5).strings == ("A",)
    with pytest.raises(ParseError, match="unknown string table"):
        read_strings(make(blob6), BASE, "qt4")


def test_invalid_utf8_is_replaced():
    blob = string_table(["x"], False, 8, False)
    blob = blob[:-2] + b"\xff\0"
    assert read_qt6_strings(make(blob), BASE).strings == ("�",)
