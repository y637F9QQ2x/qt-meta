"""Seeded mutation fuzzing: corrupt input only ever produces ParseError (or nothing at all)."""

from __future__ import annotations

import json
import random
import struct

import pytest

from qt_meta.core.errors import ParseError
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metaobject import Layout, parse_meta_object
from qt_meta.core.moc import parse_moc_data
from qt_meta.core.recover import AnalysisOptions, analyze_image, parse_class_at
from qt_meta.core.report import declarations_text, metadata_export, metadata_markdown
from qt_meta.core.signatures import find_signal_slot_strings
from qt_meta.core.strings import read_qt5_strings, read_qt6_strings

from mocgen import FEnum, ImageBuilder, sample_class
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


def test_random_bytes():
    rng = random.Random(4242)
    for _ in range(300):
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
