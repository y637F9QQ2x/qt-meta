from __future__ import annotations

import struct

import pytest

from qt_meta.core.getters import DIRECT, LOAD, NULL, decode_getter
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.symbols import (DATA, EXTERNAL, IMPORT_SLOT, MetaSymbol, Symbol, SymbolTable, c_identifier,
                                  is_activate_symbol, is_strcmp_symbol, meta_class_from_symbol, short_name)

# --------------------------------------------------------------------------- symbol names


@pytest.mark.parametrize("name, expected", [
    ("_ZN7QObject16staticMetaObjectE", ("QObject", False)),
    ("__imp__ZN2fx6Worker16staticMetaObjectE", ("fx::Worker", False)),
    ("__ZN7Counter16staticMetaObjectE", ("Counter", False)),
    ("?staticMetaObject@QWidget@@2UQMetaObject@@B", ("QWidget", False)),
    ("__imp_?staticMetaObject@Worker@fx@@2UQMetaObject@@B", ("fx::Worker", False)),
    ("?staticMetaObject@Foo@1@2UQMetaObject@@B", ("Foo::Foo", False)),
    ("??$staticMetaObject@$1?staticMetaObject@QObject@@2UQMetaObject@@B@QMetaObject@@SAPEBU0@XZ", ("QObject", True)),
    ("_ZN11QMetaObject16staticMetaObjectIL_ZN7QObject16staticMetaObjectEEEEPKS_v", ("QObject", True)),
    ("QObject::staticMetaObject", ("QObject", False)),
    ("__imp_QWidget::staticMetaObject", ("QWidget", False)),
    ("QMetaObject::staticMetaObject<ns::Foo::staticMetaObject>()", ("ns::Foo", True)),
    ("struct QMetaObject const QObject::staticMetaObject", ("QObject", False)),
])
def test_meta_names(name, expected):
    assert meta_class_from_symbol(name) == MetaSymbol(*expected)


@pytest.mark.parametrize("name", ["", "staticMetaObject", "_ZN16staticMetaObjectE", "_ZN3Foo16staticMetaObjectIiE",
                                  "?staticMetaObject@Foo@5@2UQMetaObject@@B", "foo", "_ZN99Foo16staticMetaObjectE",
                                  "_ZN11QMetaObject16staticMetaObjectE", "QMetaObject::staticMetaObject"])
def test_not_meta_names(name):
    assert meta_class_from_symbol(name) is None


@pytest.mark.parametrize("name", ["_ZN²staticMetaObject", "_ZN1²QObject16staticMetaObjectE",
                                  "_ZN³16staticMetaObjectE", "_ZN7QObject①staticMetaObjectE",
                                  "_ZN٣7QObject16staticMetaObjectE"])
def test_non_ascii_digits_are_not_lengths(name):
    # str.isdigit() accepts these, but int() rejects superscripts and circled digits: they used to raise
    assert meta_class_from_symbol(name) is None


@pytest.mark.parametrize("digit", ["²", "³", "①", "٣"])
def test_non_ascii_digits_are_not_msvc_back_references(digit):
    # only 0-9 are back-references; any other character is read as (part of) a name, never through int()
    name = f"?staticMetaObject@{digit}@@2UQMetaObject@@B"
    assert meta_class_from_symbol(name) == MetaSymbol(digit, False)
    assert meta_class_from_symbol(f"?staticMetaObject@Foo@{digit}@@2UQMetaObject@@B") == \
        MetaSymbol(f"{digit}::Foo", False)


def test_other_names():
    assert is_activate_symbol("_ZN11QMetaObject8activateEP7QObjectPKS_iPPv")
    assert is_activate_symbol("?activate@QMetaObject@@SAXPEAVQObject@@PEBU1@HPEAPEAX@Z")
    assert is_activate_symbol("QMetaObject::activate(QObject*, QMetaObject const*, int, void**)")
    assert not is_activate_symbol("_ZN7QObject7connectEv")
    assert is_strcmp_symbol("strcmp") and is_strcmp_symbol("__imp_strcmp") and is_strcmp_symbol("_strcmp")
    assert not is_strcmp_symbol("strncmp")
    assert short_name("fx::Worker") == "Worker" and short_name("Counter") == "Counter"
    assert c_identifier("fx::Worker") == "fx__Worker" and c_identifier("a-b") == "a_b" and c_identifier("") == "_"


def test_symbol_table():
    table = SymbolTable([Symbol(0x20, "_ZN7QObject16staticMetaObjectE", EXTERNAL), Symbol(0x20, "QObject", DATA),
                         Symbol(0x10, "memcpy", IMPORT_SLOT), Symbol(0x30, "x::staticMetaObject")])
    assert len(table) == 4 and [s.address for s in table] == [0x10, 0x20, 0x20, 0x30]
    assert table.at(0x20)[0].kind == EXTERNAL and table.at(0x99) == ()
    meta, symbol = table.meta_class_at(0x20)
    assert meta.class_name == "QObject" and symbol.kind == EXTERNAL
    assert table.meta_class_at(0x10) is None
    assert [m.class_name for m, _s in table.meta_symbols()] == ["QObject", "x"]


# --------------------------------------------------------------------------- getters

BASE = 0x1000


def code_image(blob: bytes, ptrsize: int = 8) -> MemoryImage:
    return MemoryImage([Region(BASE, blob + b"\xcc" * 32, ".text", executable=True)], ptrsize=ptrsize)


@pytest.mark.parametrize("blob, kind, target", [
    (b"\x48\x8d\x05" + struct.pack("<i", 0x100) + b"\xc3", DIRECT, BASE + 7 + 0x100),
    (b"\x48\x8b\x05" + struct.pack("<i", -0x10) + b"\xc3", LOAD, BASE + 7 - 0x10),
    (b"\xf3\x0f\x1e\xfa\x48\x8d\x05" + struct.pack("<i", 8) + b"\xc3", DIRECT, BASE + 11 + 8),
    (b"\x55\x48\x89\xe5\x48\x8d\x05" + struct.pack("<i", 8) + b"\x5d\xc3", DIRECT, BASE + 11 + 8),
    (b"\x33\xc0\xc3", NULL, 0),
    (b"\x31\xc0\xc3", NULL, 0),
])
def test_x86_64(blob, kind, target):
    found = decode_getter(code_image(blob), BASE, "x86_64")
    assert (found.kind, found.address) == (kind, target)


@pytest.mark.parametrize("blob", [
    b"\x48\x8d\x05" + struct.pack("<i", 0x100) + b"\x90",
    b"\x48\x8d\x0d" + struct.pack("<i", 0x100) + b"\xc3",
    b"\x55\x48\x89\xe5\x48\x8d\x05" + struct.pack("<i", 8) + b"\xc3",
    b"\x90\x90",
])
def test_x86_64_not_getters(blob):
    assert decode_getter(code_image(blob), BASE, "x86_64") is None


@pytest.mark.parametrize("blob, kind, target", [
    (b"\xb8" + struct.pack("<I", 0x407600) + b"\xc3", DIRECT, 0x407600),
    (b"\xa1" + struct.pack("<I", 0x40D37C) + b"\xc3", LOAD, 0x40D37C),
    (b"\x8b\x05" + struct.pack("<I", 0x40D380) + b"\xc3", LOAD, 0x40D380),
    (b"\x55\x8b\xec\xb8" + struct.pack("<I", 0x1234) + b"\x5d\xc3", DIRECT, 0x1234),
    (b"\x55\x89\xe5\x8b\x05" + struct.pack("<I", 0x1238) + b"\x5d\xc3", LOAD, 0x1238),
    (b"\x33\xc0\xc3", NULL, 0),
])
def test_x86(blob, kind, target):
    found = decode_getter(code_image(blob, 4), BASE, "x86")
    assert (found.kind, found.address) == (kind, target)
    assert decode_getter(code_image(blob, 4), BASE) == found  # chosen by the pointer size


def test_x86_not_getters():
    assert decode_getter(code_image(b"\xb8\x00\x00\x00\x00\x90", 4), BASE, "x86") is None
    assert decode_getter(code_image(b"\x8b\x05\x00\x00\x00\x00\x90", 4), BASE, "x86") is None


def a64(*words: int) -> bytes:
    return struct.pack(f"<{len(words)}I", *words)


def adrp(rd: int, pages: int) -> int:
    return 0x90000000 | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5) | rd


def test_aarch64():
    img = code_image(a64(adrp(0, 2), 0x91000000 | (0x18 << 10), 0xD65F03C0))
    assert decode_getter(img, BASE, "aarch64") == decode_getter(img, BASE, "arm64")
    found = decode_getter(img, BASE, "aarch64")
    assert (found.kind, found.address) == (DIRECT, (BASE & ~0xFFF) + 0x2000 + 0x18)
    found = decode_getter(code_image(a64(adrp(0, -1), 0xF9400000 | (3 << 10), 0xD65F03C0)), BASE, "aarch64")
    assert (found.kind, found.address) == (LOAD, (BASE & ~0xFFF) - 0x1000 + 24)
    adr = 0x10000000 | ((0x40 >> 2) << 5)  # adr x0, #0x40
    found = decode_getter(code_image(a64(adr, 0xD65F03C0)), BASE, "aarch64")
    assert (found.kind, found.address) == (DIRECT, BASE + 0x40)
    assert decode_getter(code_image(a64(0xD2800000, 0xD65F03C0)), BASE, "aarch64").kind == NULL
    assert decode_getter(code_image(a64(adrp(0, 1), 0xAA0003E0, 0xD65F03C0)), BASE, "aarch64") is None
    assert decode_getter(code_image(a64(adrp(1, 1), 0x91000000, 0xD65F03C0)), BASE, "aarch64") is None
    assert decode_getter(code_image(a64(adrp(0, 1), 0x91000000, 0)), BASE, "aarch64") is None
    assert decode_getter(code_image(b"\x00\x00"), BASE + 30 + 32, "aarch64") is None
    # without an architecture, 64-bit code is tried as x86-64 and then as AArch64
    assert decode_getter(code_image(a64(adr, 0xD65F03C0)), BASE).kind == DIRECT


def test_jump_thunks_and_failures():
    target = b"\x48\x8d\x05" + struct.pack("<i", 0) + b"\xc3"
    blob = b"\xe9" + struct.pack("<i", 11) + b"\xcc" * 11 + target  # jmp +11 -> BASE + 16
    found = decode_getter(code_image(blob), BASE, "x86_64")
    assert (found.kind, found.address) == (DIRECT, BASE + 16 + 7)
    loop = b"\xe9" + struct.pack("<i", -5)
    assert decode_getter(code_image(loop), BASE, "x86_64") is None
    assert decode_getter(code_image(loop), BASE, "aarch64") is None
    assert decode_getter(code_image(target), BASE, "mips") is None
    assert decode_getter(code_image(target), 0x9999, "x86_64") is None
    assert decode_getter(code_image(b"\xe9" + struct.pack("<i", 0x100000)), BASE, "x86_64") is None
