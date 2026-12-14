"""Regression tests for crafted inputs: pointer and string sprays, many regions, long names, report shapes."""

from __future__ import annotations

import struct

import pytest

from qt_meta import bn_adapter as adapter
from qt_meta.core import metaobject, recover
from qt_meta.core.connect import MethodIndex
from qt_meta.core.errors import AnalysisCancelled
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metacall import ActivateCall, EmitNote, bind_signals
from qt_meta.core.metaobject import Layout
from qt_meta.core.model import INTERNAL, MAX_TEXT_CHARS
from qt_meta.core.recover import analyze_image, parse_class_at
from qt_meta.core.report import class_declaration, metadata_markdown
from qt_meta.core.scan import MAX_SLOTS_PER_VALUE, find_pointer_slots
from qt_meta.core.signatures import MAX_SIGNAL_STRINGS, find_signal_slot_strings
from qt_meta.core.symbols import DATA, Symbol, SymbolTable

from mocgen import FClass, FEnum, FMethod, ImageBuilder, sample_class

SPRAY_BASE = 0x10000000


def _with_spray(builder: ImageBuilder, value: int, count: int) -> MemoryImage:
    image = builder.image()
    spray = Region(SPRAY_BASE, struct.pack("<Q", value) * count, ".spray", True, True, False)
    return MemoryImage(list(image.regions) + [spray], ptrsize=8)


def test_a_pointer_spray_of_a_data_array_keeps_few_slots_per_array():
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12)
    md = analyze_image(_with_spray(builder, placed.data, 5000), symbols=builder.symbol_table())
    assert [c.name for c in md.classes] == ["Counter"]
    stats = dict(md.stats)
    assert stats["pointer slots"] <= MAX_SLOTS_PER_VALUE
    assert stats["records rejected"] <= 2 * MAX_SLOTS_PER_VALUE
    assert any("pointer slots" in w and "first" in w for w in md.warnings)


def test_a_pointer_spray_of_a_record_stops_at_the_slot_cap(monkeypatch):
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12)
    monkeypatch.setattr(recover, "MAX_POINTER_SLOTS", 8)
    md = analyze_image(_with_spray(builder, placed.record, 500), symbols=builder.symbol_table())
    assert [c.name for c in md.classes] == ["Counter"]
    assert any("stopped after 8 matching slots" in w for w in md.warnings)


def test_find_pointer_slots_caps():
    data = b"".join(struct.pack("<Q", v) for v in [0x2000] * 6 + [0x3000] * 6)
    image = MemoryImage([Region(0x1000, data, "d", True, True, False)], ptrsize=8)
    notes: list = []
    assert len(find_pointer_slots(image, {0x2000, 0x3000}, max_hits=5, notes=notes)) == 5
    assert len(notes) == 1 and "stopped after 5" in notes[0]
    notes = []
    hits = find_pointer_slots(image, {0x2000, 0x3000}, per_value={0x2000}, max_per_value=2, notes=notes)
    assert [v for _a, v in hits] == [0x2000] * 2 + [0x3000] * 6
    assert len(notes) == 1 and "more than 2" in notes[0]
    # without caps nothing changes
    assert len(find_pointer_slots(image, {0x2000, 0x3000})) == 12


def test_a_signal_string_spray_is_capped():
    assert MAX_SIGNAL_STRINGS >= 1 << 16
    data = b"2a()\x00" * 50
    image = MemoryImage([Region(0x1000, data, ".rodata", True, False, False)], ptrsize=8)
    notes: list = []
    found = find_signal_slot_strings(image, max_strings=7, notes=notes)
    assert len(found) == 7 and len(notes) == 1 and "stopped after 7" in notes[0]
    assert len(find_signal_slot_strings(image)) == 50


class _CountingTuple(tuple):
    """A tuple that counts the elements read through iteration and indexing."""

    reads = 0

    def __iter__(self):
        for item in tuple.__iter__(self):
            type(self).reads += 1
            yield item

    def __getitem__(self, index):
        type(self).reads += 1
        return tuple.__getitem__(self, index)


def test_ranges_in_is_not_quadratic_in_the_regions():
    count = 2000
    regions = [Region(0x100000 + i * 0x2000, b"\0" * 64, f"s{i}", True, True, False) for i in range(count)]
    image = MemoryImage(regions, ptrsize=8)
    expected = [(r.start, r.end) for r in regions]
    _CountingTuple.reads = 0
    image._regions = _CountingTuple(image._regions)
    assert [(lo, hi) for _r, lo, hi in image.ranges_in(None)] == expected
    assert _CountingTuple.reads <= 4 * count


@pytest.mark.parametrize("ranges", [None, [(0, 1 << 40)], [(0x100010, 0x104020), (0x100000, 0x100008)],
                                    [(0x103000, 0x103001)], [(0x104030, 0x105000), (0x10, 0x20)]])
def test_ranges_in_matches_a_brute_force_search(ranges):
    regions = [Region(0x100000 + i * 0x1000, b"\0" * 0x40, f"s{i}", i % 3 != 1, True, i % 2 == 0) for i in range(8)]
    image = MemoryImage(regions, ptrsize=8)
    spans = [(r.start, r.end) for r in image.regions] if ranges is None else ranges
    for executable in (None, True, False):
        brute = []
        merged = []
        for lo, hi in sorted(s for s in spans if s[1] > s[0]):
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        for lo, hi in merged:
            for r in image.regions:
                if r.end > lo and r.start < hi and r.readable and (executable is None or r.executable == executable):
                    brute.append((r.name, max(lo, r.start), min(hi, r.end)))
        got = [(r.name, lo, hi) for r, lo, hi in image.ranges_in(ranges, executable=executable)]
        assert got == brute


def test_emit_note_text_is_clipped():
    note = EmitNote(0x10, 0x14, "A" * 1_000_000, "s" * 1_000_000 + "()")
    assert len(note.text) <= MAX_TEXT_CHARS + 3
    assert EmitNote(0x10, 0x14, "Counter", "valueChanged(int)").text == "emit Counter::valueChanged(int)"


def _hierarchy_lines(md) -> list:
    text = metadata_markdown(md, "t")
    section = text.split("## Class hierarchy", 1)[1].split("\n## ", 1)[0]
    return [line.strip() for line in section.splitlines() if line.strip().startswith("- ")]


def test_hierarchy_keeps_subclasses_of_an_unrecovered_internal_base():
    builder = ImageBuilder()
    base = builder.add_class(FClass("Base", signals=[FMethod("b")]), 12)
    builder.add_class(FClass("Derived", signals=[FMethod("d")]), 12, superdata=base.record)
    offset = base.data - builder.rodata_base
    builder.rodata[offset:offset + 4] = struct.pack("<I", 99)  # Base fails validation
    symbols = SymbolTable(builder.symbols + [Symbol(base.record, "_ZN4Base16staticMetaObjectE", DATA)])
    md = analyze_image(builder.image(), symbols=symbols)
    derived = md.find("Derived")
    assert [c.name for c in md.classes] == ["Derived"]
    assert derived.superclass.kind == INTERNAL and derived.superclass.address not in md.by_address
    assert _hierarchy_lines(md) == ["- Base", "- Derived"]


def test_hierarchy_lists_a_superclass_cycle_once():
    builder = ImageBuilder()
    first = builder.add_class(FClass("A", signals=[FMethod("a")]), 12)
    second = builder.add_class(FClass("B", signals=[FMethod("b")]), 12, superdata=first.record)
    builder.set_pointer(first.record, second.record)
    md = analyze_image(builder.image())
    assert {c.name for c in md.classes} == {"A", "B"}
    lines = _hierarchy_lines(md)
    assert sorted(lines) == ["- A", "- B"]


def test_a_flag_of_a_declared_enum_does_not_declare_it_again():
    keys = [("Horizontal", 1), ("Vertical", 2)]
    builder = ImageBuilder()
    builder.add_class(FClass("Holder", slots=[FMethod("s")],
                             enums=[FEnum("Orientation", keys),
                                    FEnum("Orientations", keys, enum_name="Orientation", flag=True)]), 12)
    md = analyze_image(builder.image())
    text = class_declaration(md.find("Holder"))
    assert text.count("enum Orientation ") == 1
    assert "Q_ENUM(Orientation)" in text and "Q_DECLARE_FLAGS(Orientations, Orientation)" in text
    assert "Q_FLAG(Orientations)" in text


def test_classes_of_one_name_keep_their_own_method_functions():
    builder = ImageBuilder()
    one = builder.add_class(FClass("Worker", signals=[FMethod("done")]), 12)
    two = builder.add_class(FClass("Worker", signals=[FMethod("done")]), 12)
    md = analyze_image(builder.image())
    assert sorted(c.address for c in md.classes) == sorted([one.record, two.record])
    calls = [ActivateCall(0x5000, 0x5004, one.record, 0), ActivateCall(0x6000, 0x6004, two.record, 0)]
    bindings, _notes = bind_signals(calls, md.by_address)
    assert {b.address: b.class_address for b in bindings} == {0x5000: one.record, 0x6000: two.record}
    functions = adapter.method_functions({b.address: b for b in bindings}, md)
    assert functions == {(one.record, 0): 0x5000, (two.record, 0): 0x6000}
    refs = adapter.method_refs(md, functions)
    assert refs[0x5000].class_address == one.record and refs[0x6000].class_address == two.record
    index_refs = MethodIndex(md.classes).lookup("done()", "2")
    assert sorted(adapter._method_function(functions, ref) for ref in index_refs) == [0x5000, 0x6000]


def test_parse_class_at_shares_a_cache_and_can_be_cancelled(monkeypatch):
    builder = ImageBuilder()
    placed = builder.add_class(FClass("bad name", slots=[FMethod("s")]), 12)
    image = builder.image()
    calls = []
    real = metaobject.read_strings

    def counting(*args, **kwargs):
        calls.append(kwargs.get("budget"))
        return real(*args, **kwargs)

    monkeypatch.setattr(metaobject, "read_strings", counting)
    assert parse_class_at(image, placed.record, layouts=[Layout.QT6]).name == "bad name"
    # the strict attempt and the lenient one share the decoded string table and a work budget
    assert len(calls) == 1 and calls[0] is not None
    with pytest.raises(AnalysisCancelled):
        parse_class_at(image, placed.record, should_cancel=lambda: True)
