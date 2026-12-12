from __future__ import annotations

import dataclasses

import binaryninja as bn
import pytest

from qt_meta.core.cgen import (TYPE_NAMES, Span, data_spans, enum_entry_type, method_entry_type,
                               property_entry_type, type_source)
from qt_meta.core.metaobject import Layout
from qt_meta.core.recover import AnalysisOptions, analyze_image

from mocgen import FClass, FEnum, FMethod, FProperty, ImageBuilder, sample_class
from qtfixtures import FIXTURES, load


def parsed_types(layout: Layout, ptrsize: int, major: int, name: str = "QMetaObject"):
    view = bn.BinaryView(b"", arch=bn.Architecture("x", ptrsize))
    result = view.parse_types_from_string(type_source(layout, ptrsize, meta_object=name, qt_major=major))
    return {str(k): v for k, v in result.types.items()}


@pytest.mark.parametrize("layout, ptrsize, size", [
    (Layout.QT5, 8, 48), (Layout.QT5, 4, 24), (Layout.QT6, 8, 56), (Layout.QT6, 4, 28),
    (Layout.QT6_INDIRECT, 8, 64), (Layout.QT6_INDIRECT, 4, 32)])
def test_type_source_sizes(layout, ptrsize, size):
    types = parsed_types(layout, ptrsize, 5 if layout is Layout.QT5 else 6)
    assert set(types) == set(TYPE_NAMES) | {"QMetaObject"}
    assert types["QMetaObject"].width == size
    assert types["QByteArrayData"].width == (24 if ptrsize == 8 else 16)
    widths = {name: types[name].width for name in TYPE_NAMES[2:]}
    assert widths == {"QtMocHeader": 56, "QtMocClassInfo": 8, "QtMocMethod5": 20, "QtMocMethod6": 24,
                      "QtMocProperty5": 12, "QtMocProperty6": 20, "QtMocEnum4": 16, "QtMocEnum5": 20,
                      "QtMocEnumKey": 8, "QtMocString": 8}
    offsets = {name: offset for offset, name, _t in types["QMetaObject"].members}
    data_slot = layout.data_slot
    assert offsets["data"] == data_slot * ptrsize


def test_call_enum_and_custom_name():
    qt5 = parsed_types(Layout.QT5, 8, 5)["QMetaObjectCall"]
    qt6 = parsed_types(Layout.QT6, 8, 6)["QMetaObjectCall"]
    assert dict((name, value) for value, name, _t in qt5.members)["IndexOfMethod"] == 10
    assert dict((name, value) for value, name, _t in qt6.members)["IndexOfMethod"] == 5
    assert "QtMetaObject" in parsed_types(Layout.QT6, 8, 6, "QtMetaObject")


def test_entry_type_names():
    assert [method_entry_type(r) for r in (8, 9)] == ["QtMocMethod5", "QtMocMethod6"]
    assert [property_entry_type(r) for r in (8, 9)] == ["QtMocProperty5", "QtMocProperty6"]
    assert [enum_entry_type(r) for r in (7, 8)] == ["QtMocEnum4", "QtMocEnum5"]


def _check_tiling(spans, length):
    position = 0
    for span in spans:
        assert span.index == position and span.count > 0
        position = span.end
    assert position == length


@pytest.mark.parametrize("name", FIXTURES)
def test_spans_tile_fixture_data_arrays(name):
    fx = load(name)
    md = analyze_image(fx.image(), symbols=fx.symbols(), options=AnalysisOptions(layouts=fx.layouts), arch=fx.arch)
    for cls in md.classes:
        spans = data_spans(cls.moc)
        _check_tiling(spans, cls.moc.length)
        labels = {s.label for s in spans}
        assert "header" in labels and "data" not in labels, (cls.name, spans)
        if cls.name == "Counter":
            assert {"class infos", "methods", "constructors", "parameters", "properties", "enumerators",
                    "enum keys", "end of data"} <= labels
            assert ("method revisions" in labels) == (fx.revision < 13)
            assert ("property notify signals" in labels) == (fx.revision < 9)
            assert ("enum key high words" in labels) == (fx.revision >= 13)


@pytest.mark.parametrize("revision", range(7, 14))
def test_spans_tile_synthetic_data_arrays(revision):
    builder = ImageBuilder()
    cls = sample_class()
    cls.enums = list(cls.enums) + [FEnum("Wides", [("High", 1 << 40)], enum_name="Wide", flag=True, wide=True)]
    builder.add_class(cls, revision)
    builder.add_class(FClass("Bare"), revision, static_metacall=False)
    md = analyze_image(builder.image())
    for found in md.classes:
        _check_tiling(data_spans(found.moc), found.moc.length)


def test_span_fallbacks():
    builder = ImageBuilder()
    builder.add_class(FClass("P", properties=[FProperty("a", "int")], slots=[FMethod("s")]), 12)
    moc = analyze_image(builder.image()).classes[0].moc
    header = list(moc.header)
    header[7] = header[5]  # properties claimed on top of the methods
    overlapping = dataclasses.replace(moc, header=tuple(header))
    assert data_spans(overlapping) == [Span(0, moc.length, "uint32_t", 1, "data")]
    short = dataclasses.replace(moc, length=10)
    assert data_spans(short) == [Span(0, 10, "uint32_t", 1, "data")]
    padded = dataclasses.replace(moc, length=moc.length + 3)
    assert data_spans(padded)[-1] == Span(moc.length - 1, 4, "uint32_t", 1, "data")
