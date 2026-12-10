from __future__ import annotations

import pytest

from qt_meta.core.errors import ParseError
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metaobject import (MAX_RELATED, Layout, layouts_for_revision, parse_meta_object, read_record,
                                     read_related)

from mocgen import FClass, FMethod, ImageBuilder, sample_class


def test_layout_properties():
    assert [l.slots for l in Layout] == [6, 7, 8]
    assert [l.data_slot for l in Layout] == [2, 2, 3]
    assert [l.string_kind for l in Layout] == ["qt5", "qt6", "qt6"]
    assert Layout.QT6_INDIRECT.fields[:2] == ("superdata_direct", "superdata_getter")
    assert "metaTypes" not in Layout.QT5.fields and Layout.QT6.fields[5] == "metaTypes"
    assert "Windows" in Layout.QT6_INDIRECT.label and Layout.QT5.label == "Qt 5"
    assert layouts_for_revision(8) == (Layout.QT5,)
    assert layouts_for_revision(9) == (Layout.QT6, Layout.QT6_INDIRECT)


@pytest.mark.parametrize("layout", list(Layout))
def test_record_fields(layout):
    builder = ImageBuilder()
    getter = builder.getter(0x1234) if layout is Layout.QT6_INDIRECT else 0
    placed = builder.add_class(sample_class(), 8 if layout is Layout.QT5 else 12, layout, superdata=0, getter=getter)
    record = read_record(builder.image(), placed.record, layout)
    assert record.stringdata == placed.stringdata and record.data == placed.data
    assert record.static_metacall == placed.static_metacall and record.extradata == 0 and record.related == 0
    assert record.size == layout.slots * 8 and record.metatypes == 0
    assert record.super_getter == getter and record.superdata == 0
    assert record.field_address("data") == placed.record + 8 * layout.data_slot


def test_read_record_alignment():
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12)
    with pytest.raises(ParseError, match="aligned"):
        read_record(builder.image(), placed.record + 4, Layout.QT6)


@pytest.mark.parametrize("layout", [Layout.QT6, Layout.QT6_INDIRECT])
def test_related(layout):
    builder = ImageBuilder()
    pairs = [(0x111, 0), (0, 0x222)] if layout is Layout.QT6_INDIRECT else [(0x111, 0), (0x333, 0)]
    placed = builder.add_class(sample_class(), 12, layout, related=pairs)
    record = read_record(builder.image(), placed.record, layout)
    assert read_related(builder.image(), record) == tuple(pairs)
    empty = builder.add_class(FClass("E"), 12, layout)
    assert read_related(builder.image(), read_record(builder.image(), empty.record, layout)) == ()


def test_related_cap():
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12, related=[(0x10, 0)] * (MAX_RELATED + 1))
    record = read_record(builder.image(), placed.record, Layout.QT6)
    with pytest.raises(ParseError, match="related"):
        read_related(builder.image(), record)


def corrupt(builder, placed, layout, field, value):
    builder.set_pointer(placed.record + layout.fields.index(field) * builder.ptrsize, value)
    return builder.image()


def test_parse_errors():
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12)
    parsed = parse_meta_object(builder.image(), placed.record, Layout.QT6)
    assert parsed.class_name == "Counter" and parsed.strings.get(0) == "Counter"
    cases = [("data", 0x999999, "data pointer"), ("stringdata", 0x999999, "stringdata"),
             ("extradata", 8, "extradata"), ("static_metacall", placed.data, "does not point to code"),
             ("relatedMetaObjects", 0x999999, "relatedMetaObjects"), ("metaTypes", 0x999999, "metaTypes")]
    for field, value, message in cases:
        builder = ImageBuilder()
        placed = builder.add_class(sample_class(), 12)
        with pytest.raises(ParseError, match=message):
            parse_meta_object(corrupt(builder, placed, Layout.QT6, field, value), placed.record, Layout.QT6)
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12)
    img = corrupt(builder, placed, Layout.QT6, "extradata", 8)
    assert parse_meta_object(img, placed.record, Layout.QT6, strict=False).class_name == "Counter"
    with pytest.raises(ParseError, match="revision 12 data in a Qt 5"):
        parse_meta_object(builder.image(), placed.record, Layout.QT5)


def test_old_revision_is_rejected():
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12)
    offset = placed.data - builder.rodata_base
    builder.rodata[offset:offset + 4] = (5).to_bytes(4, "little")
    with pytest.raises(ParseError, match="revision 5"):
        parse_meta_object(builder.image(), placed.record, Layout.QT6)


def test_indirect_checks():
    builder = ImageBuilder()
    getter = builder.getter(0x100)
    placed = builder.add_class(sample_class(), 12, Layout.QT6_INDIRECT, superdata=0x500, getter=getter)
    with pytest.raises(ParseError, match="both a direct"):
        parse_meta_object(builder.image(), placed.record, Layout.QT6_INDIRECT)
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12, Layout.QT6_INDIRECT, getter=0x10000)
    with pytest.raises(ParseError, match="getter"):
        parse_meta_object(builder.image(), placed.record, Layout.QT6_INDIRECT)


def test_class_name_must_look_like_cpp():
    builder = ImageBuilder()
    placed = builder.add_class(FClass("not a name", slots=[FMethod("s")]), 12)
    with pytest.raises(ParseError, match="C\\+\\+ name"):
        parse_meta_object(builder.image(), placed.record, Layout.QT6)
    assert parse_meta_object(builder.image(), placed.record, Layout.QT6, strict=False).class_name == "not a name"


def test_unmapped_record():
    with pytest.raises(ParseError):
        parse_meta_object(MemoryImage([Region(0x1000, b"\0" * 8)]), 0x1000, Layout.QT6)
