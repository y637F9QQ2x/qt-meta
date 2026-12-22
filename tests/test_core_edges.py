"""Edge cases of the core modules that the broader tests do not reach."""

from __future__ import annotations

import dataclasses
import struct

import pytest

from qt_meta.core import constants as C
from qt_meta.core.cgen import data_spans
from qt_meta.core.connect import AddressUse, MethodIndex, MethodRef, StringUse, pair_address_uses, pair_string_uses
from qt_meta.core.errors import AnalysisCancelled, ParseError
from qt_meta.core.getters import decode_getter
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metaobject import Layout, parse_meta_object
from qt_meta.core.model import EXTERNAL, UNKNOWN, QtMetadata
from qt_meta.core.moc import parse_moc_data
from qt_meta.core.recover import analyze_image
from qt_meta.core.report import class_declaration, declarations_text, metadata_export, metadata_markdown
from qt_meta.core.metacall import Binding
from qt_meta.core.resolve import Resolver
from qt_meta.core.scan import WINDOW, find_headers
from qt_meta.core.signatures import find_signal_slot_strings, parse_signal_slot
from qt_meta.core.strings import read_strings
from qt_meta.core.symbols import FUNCTION, Symbol, SymbolTable, meta_class_from_symbol

from mocgen import FClass, FMethod, FProperty, ImageBuilder, MocWriter, sample_class, string_table


def test_constant_helpers():
    assert C.revision_label(14).startswith("newer than Qt 6.9") and C.revision_label(6) == "unsupported revision 6"
    assert C.flag_names(0x1 | 0x8000_0000, C.ENUM_FLAG_NAMES) == ("Flag", "0x80000000")
    assert C.call_value("ConstructInPlace", 8) == -1 and C.call_value("ConstructInPlace", 12) == 10
    assert C.call_name(99, 12) == "Call(99)" and C.call_name(10, 8) == "IndexOfMethod"
    assert C.type_name(0x9999, 12) == "QMetaType(0x9999)" and C.type_name(27, 8) == "QRegExp"
    assert not C.is_builtin_id(-1, 12) and not C.is_builtin_id(1024, 8) and C.is_builtin_id(1024, 12)


@pytest.mark.parametrize("name", ["?staticMetaObject@@2UQMetaObject@@B", "?staticMetaObject@Foo",
                                  "?staticMetaObject@F?o@@2UQMetaObject@@B", "?staticMetaObject@Foo@@3UX@@B",
                                  "x?staticMetaObject@"])
def test_msvc_names_that_are_not_meta_objects(name):
    assert meta_class_from_symbol(name) is None


def test_aarch64_code_at_the_end_of_memory():
    image = MemoryImage([Region(0x1000, struct.pack("<I", 0xD65F03C0), executable=True)])
    assert decode_getter(image, 0x1000, "aarch64") is None


def test_parameters_past_the_mapped_array():
    strings, words = MocWriter(12).build(FClass("A", slots=[FMethod("s", params=[("int", "x")])]))
    blob = string_table(strings, False, 8, False)
    words[words[5] + 2] = 0x3000  # the parameter block of the slot, far past the array
    image = MemoryImage([Region(0x1000, blob), Region(0x2000, struct.pack(f"<{len(words)}I", *words))])
    with pytest.raises(ParseError, match="outside the mapped array"):
        parse_moc_data(image, 0x2000, read_strings(image, 0x1000, "qt6"))


def test_unreadable_related_array_while_following_links():
    builder = ImageBuilder()
    target = builder.add_class(FClass("Target", slots=[FMethod("s")]), 12)
    holder = builder.add_class(FClass("Holder", slots=[FMethod("s")]), 12, superdata=target.record)
    # the related array: one entry in the last bytes of .data, then the end of the region
    builder.data += builder.ptr(target.record)
    builder.set_pointer(holder.record + 4 * 8, builder.data_base + len(builder.data) - 8)
    image = builder.image()
    md = analyze_image(image, scan_ranges=[(holder.data, holder.data + 4)])
    assert {c.name for c in md.classes} == {"Holder", "Target"}
    # the link read before the end of the region is kept, and the unreadable rest is marked and noted
    related = md.by_name["Holder"].related
    assert [(r.kind, r.name, r.address) for r in related[:1]] == [("internal", "Target", target.record)]
    assert [r.via for r in related[1:]] == ["unreadable related meta objects"]
    related_at = builder.data_base + len(builder.data) - 8
    assert (f"related meta objects of Holder at {related_at:#x}: at least 1 links, later ones not read "
            "(related meta object 1 is not mapped)") in md.warnings
    with pytest.raises(AnalysisCancelled):
        calls = []
        analyze_image(image, scan_ranges=[(holder.data, holder.data + 4)],
                      should_cancel=lambda: calls.append(1) or len(calls) > 5)


def test_getter_symbol_fallback():
    builder = ImageBuilder()
    getter = builder.getter(builder.data_base + 0x3000)  # returns an address no meta object lives at
    placed = builder.add_class(FClass("W", slots=[FMethod("s")]), 12, Layout.QT6_INDIRECT, getter=getter)
    symbols = SymbolTable([Symbol(getter, "_ZN11QMetaObject16staticMetaObjectIL_ZN7QWidget16staticMetaObjectEEEEPKS_v",
                                  FUNCTION)])
    image = builder.image()
    parsed = parse_meta_object(image, placed.record, Layout.QT6_INDIRECT)
    ref = Resolver(image, symbols, {placed.record: parsed}, "x86_64").superclass(parsed)
    assert (ref.kind, ref.name, ref.via) == (EXTERNAL, "QWidget", "getter symbol")
    unnamed = Resolver(image, SymbolTable(), {placed.record: parsed}, "x86_64").superclass(parsed)
    assert unnamed.kind == UNKNOWN


def test_windows_at_window_boundaries():
    strings, words = MocWriter(12).build(FClass("A", slots=[FMethod("s")]))
    blob = struct.pack(f"<{len(words)}I", *words)
    data = bytearray(2 * WINDOW)
    data[WINDOW:WINDOW + len(blob)] = blob  # starts exactly where the second window starts
    image = MemoryImage([Region(0x100000, bytes(data))])
    assert find_headers(image) == {0x100000 + WINDOW: 12}
    text = bytearray(64)
    text[30:30 + 12] = b"2signal(int)"
    flat = MemoryImage([Region(0x1000, bytes(text) + b"\x002bad(()\0")])
    assert [s.signature for s in find_signal_slot_strings(flat, window=32)] == ["signal(int)"]
    assert parse_signal_slot(b"2bad(()") is None


def test_string_pairing_edges():
    index = MethodIndex(analyze_image(_counter_image()).classes)
    first = StringUse(0x100, 0x110, parse_signal_slot(b"2valueChanged(int)", 0x900))
    same = StringUse(0x100, 0x110, parse_signal_slot(b"2valueChanged(int)", 0x900))
    edges, unpaired = pair_string_uses([first, same], index)
    assert edges == [] and len(unpaired) == 2
    lonely = StringUse(0x100, 0x120, parse_signal_slot(b"2changed()", 0x910))
    edges, unpaired = pair_string_uses([lonely], index)
    assert edges == [] and unpaired == [lonely]


def test_address_pairing_with_two_signals():
    first = MethodRef("A", 0, "signal", "a()")
    second = MethodRef("A", 1, "signal", "b()")
    uses = [AddressUse(0x10, 0x20, 0x1), AddressUse(0x10, 0x18, 0x2)]
    edges = pair_address_uses(uses, {0x1: first, 0x2: second})
    assert [(e.signal.signature, e.slot.signature) for e in edges] == [("b()", "a()")]
    assert pair_address_uses([AddressUse(0x10, 0x20, 0x1)], {0x1: first}) == []


def test_span_gaps():
    moc = analyze_image(_counter_image()).by_name["Counter"].moc
    spans = data_spans(dataclasses.replace(moc, class_infos=()))  # the class-info ints become a gap
    assert (spans[1].label, spans[1].index, spans[1].count) == ("data", 14, 2)


def _counter_image():
    builder = ImageBuilder()
    builder.add_class(sample_class(), 12)
    return builder.image()


def test_report_edges():
    builder = ImageBuilder()
    builder.add_class(FClass("ns", enums=[], infos=[("Doc", "yes")], flags=C.PROPERTY_ACCESS_IN_STATIC_METACALL),
                      12, static_metacall=False)
    builder.add_class(FClass("W", properties=[FProperty("wo", "int", flags=C.PROP_WRITABLE | C.PROP_DESIGNABLE |
                                                         C.PROP_SCRIPTABLE | C.PROP_STORED)],
                             slots=[FMethod("s")]), 12)
    previous = 0
    for depth in range(70):
        placed = builder.add_class(FClass(f"D{depth}", slots=[FMethod("s")]), 12, superdata=previous)
        previous = placed.record
    md = analyze_image(builder.image())
    assert 'Q_CLASSINFO("Doc", "yes")' in class_declaration(md.find("ns"))
    assert "Q_PROPERTY(int wo WRITE <setter>)" in class_declaration(md.find("W"))
    text = metadata_markdown(md, "deep")
    assert "- D0" in text and "- D69" not in text
    partial = QtMetadata(tuple(c for c in md.classes if c.name != "D0"), 8, False)
    assert "class D1 : public D0" in declarations_text(partial)
    cls = md.find("W")
    data = metadata_export(md, bindings=[Binding(1, "W", "READ accessor", "wo", "medium", "case", None,
                                                 cls.moc.properties[0])])
    assert data["functions"][0]["role"] == "READ accessor"
