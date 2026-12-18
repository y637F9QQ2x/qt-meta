"""Seeded mutation fuzzing: corrupt input only ever produces ParseError (or nothing at all)."""

from __future__ import annotations

import json
import os
import random
import struct
import time

import pytest

from qt_meta.core import report
from qt_meta.core.errors import ParseError
from qt_meta.core.getters import GetterTarget, decode_getter
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metaobject import Layout, parse_meta_object
from qt_meta.core.model import MAX_NAME_CHARS
from qt_meta.core.moc import parse_moc_data
from qt_meta.core.recover import BUDGET_NOTE, AnalysisOptions, analyze_image, parse_class_at
from qt_meta.core.report import (REPORT_TRUNCATED, class_comment, declarations_text, metadata_export,
                                 metadata_markdown, metadata_plaintext)
from qt_meta.core.signatures import find_signal_slot_strings, parse_signal_slot, signature_key, type_key
from qt_meta.core.strings import read_qt5_strings, read_qt6_strings
from qt_meta.core.symbols import MetaSymbol, _itanium_classes, meta_class_from_symbol

from mocgen import FClass, FEnum, FMethod, FProperty, ImageBuilder, sample_class
from qtfixtures import load

ITERATIONS = 2400


def bases():
    out = []
    for revision in range(7, 14):
        for layout in ([Layout.QT5] if revision <= 8 else [Layout.QT6, Layout.QT6_INDIRECT]):
            builder = ImageBuilder(ptrsize=8 if revision % 2 else 4, big_endian=revision == 10)
            cls = sample_class()
            if revision == 13:
                cls.enums = list(cls.enums) + [FEnum("W", [("H", 1 << 33)], enum_name="V", flag=True, wide=True)]
            base = builder.extern("_ZN7QObject16staticMetaObjectE")
            first = builder.add_class(cls, revision, layout, superdata=0 if layout is Layout.QT6_INDIRECT else base)
            builder.add_class(sample_class("fx::Worker"), revision, layout,
                              superdata=0 if layout is Layout.QT6_INDIRECT else first.record,
                              related=[(first.record, 0)])
            out.append((builder.image(), builder.symbol_table(), [p.record for p in builder.placed], layout))
    for name in ("qt5152-elf-x86_64", "qt693-pe-x86_64", "qt653-elf-s390x"):
        fx = load(name)
        out.append((fx.image(), fx.symbols(), list(fx.meta_objects().values()), fx.layout))
    return out


BASES = bases()


def mutate(image: MemoryImage, rng: random.Random) -> MemoryImage:
    regions = []
    for region in image.regions:
        data = bytearray(region.data)
        if data and not region.executable and rng.random() < 0.9:
            for _ in range(rng.randint(1, 12)):
                position = rng.randrange(len(data))
                choice = rng.random()
                if choice < 0.5:
                    data[position] ^= 1 << rng.randrange(8)
                elif choice < 0.8 and position + 4 <= len(data):
                    value = rng.choice([0, 1, 7, 13, 14, 0xFF, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
                                        rng.getrandbits(32)])
                    data[position:position + 4] = struct.pack("<I", value)
                else:
                    data[position] = rng.getrandbits(8)
            if rng.random() < 0.05:
                del data[rng.randrange(len(data)):]
        regions.append(Region(region.start, bytes(data), region.name, region.readable, region.writable,
                              region.executable))
    return MemoryImage(regions, ptrsize=image.ptrsize, big_endian=image.big_endian)


@pytest.mark.parametrize("seed", range(4))
def test_mutated_images_never_raise_unexpected_errors(seed):
    rng = random.Random(seed * 7919 + 17)
    for _ in range(ITERATIONS // 4):
        image, symbols, records, layout = rng.choice(BASES)
        broken = mutate(image, rng)
        md = analyze_image(broken, symbols=symbols, options=AnalysisOptions(allow_newer=rng.random() < 0.3),
                           arch=rng.choice(["x86_64", None]))
        json.dumps(metadata_export(md))
        declarations_text(md)
        metadata_markdown(md, "fuzz")
        for record in records:
            for strict in (True, False):
                try:
                    parse_meta_object(broken, record, layout, strict=strict, allow_newer=not strict)
                except ParseError:
                    pass
            try:
                parse_class_at(broken, record, symbols=symbols)
            except ParseError:
                pass


def long_name_base():
    """A class whose names are longer than the reports print, and a class that refers to it."""
    builder = ImageBuilder()
    name = "ns::" + "L" * 3000
    signal = "s" * 2000
    first = builder.add_class(FClass(name, signals=[FMethod(signal, params=[("int", "v" * 1500)])],
                                     slots=[FMethod("t" * 1200, params=[("Q" * 1100, "w")])],
                                     constructors=[FMethod("", "", [("int", f"x{n}")]) for n in range(6)],
                                     properties=[FProperty("p" * 1800 + str(n), "int", notify=signal) for n in range(6)],
                                     enums=[FEnum("E" * 1100, [("K" * 1300, 1)])], infos=[("k" * 1100, "v")]), 12)
    builder.add_class(sample_class("Derived"), 12, superdata=first.record, related=[(first.record, 0)] * 3)
    return builder.image(), [p.record for p in builder.placed]


LONG_BASE = long_name_base()
REPORT_CAP = 1 << 14  # small enough that the mutated reports often reach it


@pytest.mark.parametrize("seed", range(4))
def test_mutated_images_render_bounded_reports(seed, monkeypatch):
    monkeypatch.setattr(report, "MAX_REPORT_CHARS", REPORT_CAP)
    rng = random.Random(seed * 104729 + 61)
    cut = 0
    for _ in range(ITERATIONS // 4):
        image, records = LONG_BASE
        broken = mutate(image, rng)
        md = analyze_image(broken, options=AnalysisOptions(allow_newer=rng.random() < 0.3))
        for text in (metadata_markdown(md, "fuzz"), metadata_plaintext(md, "fuzz"), declarations_text(md)):
            assert len(text) <= REPORT_CAP + 1024
            cut += REPORT_TRUNCATED in text
        json.dumps(metadata_export(md))
        for cls in md.classes:
            assert all(len(line) <= 2 * MAX_NAME_CHARS + 256 for line in class_comment(cls))
        for record in records:
            try:
                parse_class_at(broken, record)
            except ParseError:  # (LimitError included) the only error the parser raises
                pass
    assert cut >= 100  # the cap is exercised, not only met by small reports


def test_bases_fit_the_default_budget():
    for image, symbols, _records, _layout in BASES:
        md = analyze_image(image, symbols=symbols)
        assert md.classes and BUDGET_NOTE not in md.warnings


def test_random_bytes():
    rng = random.Random(4242)
    for _ in range(ITERATIONS):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 512)))
        image = MemoryImage([Region(0x1000, blob)], ptrsize=rng.choice([4, 8]), big_endian=rng.random() < 0.5)
        analyze_image(image)
        find_signal_slot_strings(image)
        for reader in (read_qt5_strings, read_qt6_strings):
            try:
                table = reader(image, 0x1000)
            except ParseError:
                continue
            try:
                parse_moc_data(image, 0x1000, table, strict=False, allow_newer=True)
            except ParseError:
                pass


# --------------------------------------------------------------------------- symbol names


SYMBOL_NAMES = (
    "_ZN7QObject16staticMetaObjectE", "__imp__ZN2fx6Worker16staticMetaObjectE", "__ZN7Counter16staticMetaObjectE",
    "?staticMetaObject@QWidget@@2UQMetaObject@@B", "__imp_?staticMetaObject@Worker@fx@@2UQMetaObject@@B",
    "?staticMetaObject@Foo@1@2UQMetaObject@@B",
    "??$staticMetaObject@$1?staticMetaObject@QObject@@2UQMetaObject@@B@QMetaObject@@SAPEBU0@XZ",
    "_ZN11QMetaObject16staticMetaObjectIL_ZN7QObject16staticMetaObjectEEEEPKS_v",
    "QObject::staticMetaObject", "__imp_QWidget::staticMetaObject",
    "QMetaObject::staticMetaObject<ns::Foo::staticMetaObject>()",
)
#: Characters that look like digits to str.isdigit() but not to int(), and the separators of the manglings.
SYMBOL_POOL = "²³①٣@?$0123456789_ZNEI:<>()*& "


def mutate_name(name: str, rng: random.Random) -> str:
    chars = list(name)
    for _ in range(rng.randint(1, 6)):
        position = rng.randrange(len(chars) + 1)
        choice = rng.random()
        if choice < 0.3 and chars:  # replace a character
            chars[min(position, len(chars) - 1)] = rng.choice([rng.choice(SYMBOL_POOL), chr(rng.randrange(32, 0x3000))])
        elif choice < 0.5:  # insert one
            chars.insert(position, rng.choice(SYMBOL_POOL))
        elif choice < 0.65:  # truncate
            del chars[position:]
        elif choice < 0.85:  # inflate a length field
            chars[position:position] = list(str(rng.choice([0, 9, 16, 99, 4096, 10 ** 6, 10 ** 12])))
        else:  # repeat a piece
            chars[position:position] = chars[position:position + rng.randint(1, 8)] * rng.randint(1, 50)
    return "".join(chars)


def test_mutated_symbol_names():
    rng = random.Random(1717)
    for _ in range(ITERATIONS):
        found = meta_class_from_symbol(mutate_name(rng.choice(SYMBOL_NAMES), rng))
        assert found is None or isinstance(found, MetaSymbol)
    started = time.perf_counter()
    run = "_ZN3" * (1 << 14)  # 64 KiB of chains that each walk to the end
    assert meta_class_from_symbol(run) is None
    assert list(_itanium_classes(run + "X")) == []
    elapsed = time.perf_counter() - started
    if os.environ.get("QT_META_PERF"):  # opt-in wall-clock bound; the scan's work bound is in symbols
        assert elapsed < 10


# --------------------------------------------------------------------------- getter code


def _adrp(pages: int) -> int:
    return 0x90000000 | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5)


GETTER_CODE = (
    b"\x48\x8d\x05" + struct.pack("<i", 0x100) + b"\xc3",                          # lea rax, [rip+x]; ret
    b"\x48\x8b\x05" + struct.pack("<i", -0x10) + b"\xc3",                          # mov rax, [rip+x]; ret
    b"\xf3\x0f\x1e\xfa\x48\x8d\x05" + struct.pack("<i", 8) + b"\xc3",              # endbr64 first
    b"\x55\x48\x89\xe5\x48\x8d\x05" + struct.pack("<i", 8) + b"\x5d\xc3",          # with a frame
    b"\xe9" + struct.pack("<i", 11) + b"\xcc" * 11 + b"\x48\x8d\x05" + struct.pack("<i", 0) + b"\xc3",  # jmp thunk
    b"\x33\xc0\xc3",                                                                 # return nullptr
    b"\xb8" + struct.pack("<I", 0x407600) + b"\xc3",                               # x86: mov eax, imm32
    b"\xa1" + struct.pack("<I", 0x40D37C) + b"\xc3",                               # x86: mov eax, [moffs32]
    b"\x55\x8b\xec\x8b\x05" + struct.pack("<I", 0x1238) + b"\x5d\xc3",             # x86: ModRM form, frame
    struct.pack("<3I", _adrp(2), 0x91000000 | (0x18 << 10), 0xD65F03C0),           # adrp; add; ret
    struct.pack("<3I", _adrp(-1), 0xF9400000 | (3 << 10), 0xD65F03C0),             # adrp; ldr; ret
    struct.pack("<2I", 0x10000000 | ((0x40 >> 2) << 5), 0xD65F03C0),               # adr; ret
    struct.pack("<2I", 0xD2800000, 0xD65F03C0),                                     # mov x0, #0; ret
)


def test_mutated_getter_code():
    rng = random.Random(2929)
    for _ in range(ITERATIONS):
        code = bytearray(rng.choice(GETTER_CODE))
        for _ in range(rng.randint(0, 4)):
            position = rng.randrange(len(code) + 1)
            choice = rng.random()
            if choice < 0.5 and position < len(code):
                code[position] ^= 1 << rng.randrange(8)
            elif choice < 0.7 and position < len(code):
                code[position] = rng.getrandbits(8)
            elif choice < 0.85:
                del code[position:]
            else:
                code[position:position] = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 8)))
        base = rng.choice([0x1000, 0x400000, 0x7FFFF000, 0xFFFFF000])
        padding = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 16)))
        image = MemoryImage([Region(base, bytes(code) + padding, ".text", executable=True)],
                            ptrsize=rng.choice([4, 8]), big_endian=rng.random() < 0.2)
        address = base + rng.randrange(-4, len(code) + 4)
        for arch in ("x86_64", "x86", "aarch64", "arm64", None, "mips"):
            found = decode_getter(image, address, arch)
            assert found is None or isinstance(found, GetterTarget)


# --------------------------------------------------------------------------- SIGNAL()/SLOT() strings


SIGNAL_STRINGS = (b"2valueChanged(int)", b"1show(int)", b"0method()", b"1setValue( int )",
                  b"2changed(const QString &, QList<QPair<int,int> >)", b"2f(QMap<QString,QVariant>,bool)")


def test_mutated_signal_slot_strings():
    rng = random.Random(3131)
    for _ in range(ITERATIONS):
        raw = bytearray(rng.choice(SIGNAL_STRINGS))
        for _ in range(rng.randint(1, 5)):
            position = rng.randrange(len(raw) + 1)
            choice = rng.random()
            if choice < 0.3:  # unbalanced brackets and separators
                raw[position:position] = rng.choice([b"(", b")", b"<", b">", b",", b"[", b"]"]) * rng.randint(1, 3)
            elif choice < 0.45:  # deep template nesting
                raw[position:position] = rng.choice([b"<", b"A<", b"QList<"]) * rng.randint(1, 2000)
            elif choice < 0.6:  # long whitespace
                raw[position:position] = rng.choice([b" ", b"\t", b"\n"]) * rng.randint(1, 1000)
            elif choice < 0.8 and raw:
                del raw[position:position + rng.randint(1, 5)]
            elif raw:
                raw[min(position, len(raw) - 1)] = rng.getrandbits(8)
        following = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 32)))
        found = parse_signal_slot(bytes(raw), 0x10, rng.choice([following, b"main.cpp:12\0", b""]))
        if found is not None:
            assert found.key == signature_key(found.signature) and found.kind in ("method", "slot", "signal")
        text = bytes(raw).decode("latin-1")
        assert isinstance(signature_key(text), str) and isinstance(type_key(text), str)
