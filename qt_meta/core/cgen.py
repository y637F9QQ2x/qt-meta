"""C declarations for the moc structures, and the typed layout of a data array.

:func:`type_source` returns C source that defines ``QMetaObject`` (in the
layout of the binary), the Qt 5 ``QByteArrayData`` string header, the
``QMetaObject::Call`` enum and one struct per kind of data-array entry
(``QtMocHeader``, ``QtMocMethod``, ``QtMocProperty``, ...).
:func:`data_spans` cuts a decoded data array into typed pieces (the header,
each table, the parameter blocks, the enum keys, ...) so the adapter can
define one data variable per piece; every int of the array belongs to
exactly one piece.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

from . import constants as C
from .metaobject import Layout
from .moc import MocData

__all__ = ["Span", "data_spans", "enum_entry_type", "method_entry_type", "property_entry_type", "type_source",
           "TYPE_NAMES"]

#: Names of the structs :func:`type_source` defines (besides ``QMetaObject``).
TYPE_NAMES: Tuple[str, ...] = (
    "QMetaObjectCall", "QByteArrayData", "QtMocHeader", "QtMocClassInfo", "QtMocMethod5", "QtMocMethod6",
    "QtMocProperty5", "QtMocProperty6", "QtMocEnum4", "QtMocEnum5", "QtMocEnumKey", "QtMocString",
)


def method_entry_type(revision: int) -> str:
    return "QtMocMethod5" if revision < 9 else "QtMocMethod6"


def property_entry_type(revision: int) -> str:
    return "QtMocProperty5" if revision < 9 else "QtMocProperty6"


def enum_entry_type(revision: int) -> str:
    return "QtMocEnum4" if revision < 8 else "QtMocEnum5"


def _fields(names: str) -> str:
    return "".join(f"    uint32_t {name};\n" for name in names.split())


def type_source(layout: Layout, ptrsize: int, *, meta_object: str = "QMetaObject", qt_major: int = 6) -> str:
    """C declarations of the moc structures for ``layout`` and pointer size ``ptrsize``."""
    calls = C.CALLS_QT5 if qt_major == 5 else C.CALLS_QT6
    enum_body = "".join(f"    {name} = {value},\n" for value, name in enumerate(calls))
    padding = "    uint32_t padding;\n" if ptrsize == 8 else ""
    offset = "int64_t" if ptrsize == 8 else "int32_t"
    metacall = "void (* static_metacall)(struct QObject* _o, enum QMetaObjectCall _c, int32_t _id, void** _a);"
    if layout is Layout.QT6_INDIRECT:
        superdata = (f"    struct {meta_object} const* superdata_direct;\n"
                     f"    struct {meta_object} const* (* superdata_getter)();\n")
    else:
        superdata = f"    struct {meta_object} const* superdata;\n"
    stringdata = "struct QByteArrayData const*" if layout is Layout.QT5 else "uint32_t const*"
    metatypes = "" if layout is Layout.QT5 else "    void const* const* metaTypes;\n"
    header = " ".join(C.HEADER_FIELDS)
    return (
        "struct QObject;\n"
        f"enum QMetaObjectCall : int32_t\n{{\n{enum_body}}};\n"
        f"struct QByteArrayData\n{{\n    int32_t ref;\n    int32_t size;\n    uint32_t alloc;\n{padding}"
        f"    {offset} offset;\n}};\n"
        f"struct {meta_object}\n{{\n{superdata}    {stringdata} stringdata;\n    uint32_t const* data;\n"
        f"    {metacall}\n    void const* relatedMetaObjects;\n{metatypes}    void* extradata;\n}};\n"
        f"struct QtMocHeader\n{{\n{_fields(header)}}};\n"
        f"struct QtMocClassInfo\n{{\n{_fields('key value')}}};\n"
        f"struct QtMocMethod5\n{{\n{_fields('name argc parameters tag flags')}}};\n"
        f"struct QtMocMethod6\n{{\n{_fields('name argc parameters tag flags metaTypeOffset')}}};\n"
        f"struct QtMocProperty5\n{{\n{_fields('name type flags')}}};\n"
        f"struct QtMocProperty6\n{{\n{_fields('name type flags notifyId revision')}}};\n"
        f"struct QtMocEnum4\n{{\n{_fields('name flags keyCount data')}}};\n"
        f"struct QtMocEnum5\n{{\n{_fields('name enumName flags keyCount data')}}};\n"
        f"struct QtMocEnumKey\n{{\n{_fields('name value')}}};\n"
        f"struct QtMocString\n{{\n{_fields('offset size')}}};\n"
    )


@dataclass(frozen=True)
class Span:
    """``count`` elements of ``type_name`` (``width`` ints each) at int ``index`` of the data array."""

    index: int
    count: int
    type_name: str
    width: int
    label: str

    @property
    def end(self) -> int:
        return self.index + self.count * self.width


def data_spans(moc: MocData) -> List[Span]:
    """The typed pieces of ``moc``'s data array, in order, covering all of its ``length`` ints.

    If the tables overlap (a data array no moc version writes), the whole
    array is one ``uint32_t`` piece.
    """
    rev = min(moc.revision, C.MAX_KNOWN_REVISION)
    h = moc.header
    spans: List[Span] = [Span(0, 1, "QtMocHeader", C.HEADER_SIZE, "header")]
    method_size = moc.method_entry_size
    if moc.class_infos:
        spans.append(Span(h[3], len(moc.class_infos), "QtMocClassInfo", 2, "class infos"))
    if moc.methods:
        spans.append(Span(h[5], len(moc.methods), method_entry_type(rev), method_size, "methods"))
        if rev < 13 and any(m.revisioned for m in moc.methods):
            spans.append(Span(h[5] + len(moc.methods) * method_size, len(moc.methods), "uint32_t", 1,
                              "method revisions"))
    if moc.constructors:
        spans.append(Span(h[11], len(moc.constructors), method_entry_type(rev), method_size, "constructors"))
    for method in moc.methods + moc.constructors:
        start = method.parameters - (1 if rev >= 13 and method.revisioned else 0)
        size = method.parameters + 1 + 2 * len(method.arguments) - start
        spans.append(Span(start, size, "uint32_t", 1, "parameters"))
    if moc.properties:
        size = moc.property_entry_size
        spans.append(Span(h[7], len(moc.properties), property_entry_type(rev), size, "properties"))
        if rev < 9:
            position = h[7] + size * len(moc.properties)
            if any(p.has(C.PROP_NOTIFY) for p in moc.properties):
                spans.append(Span(position, len(moc.properties), "uint32_t", 1, "property notify signals"))
                position += len(moc.properties)
            if any(p.has(C.PROP_REVISIONED) for p in moc.properties):
                spans.append(Span(position, len(moc.properties), "uint32_t", 1, "property revisions"))
    if moc.enumerators:
        spans.append(Span(h[9], len(moc.enumerators), enum_entry_type(rev), moc.enum_entry_size, "enumerators"))
        for enum in moc.enumerators:
            if enum.keys:
                spans.append(Span(enum.data, len(enum.keys), "QtMocEnumKey", 2, "enum keys"))
                if enum.is_64bit:
                    spans.append(Span(enum.data + 2 * len(enum.keys), len(enum.keys), "uint32_t", 1,
                                      "enum key high words"))
    spans.sort(key=lambda span: (span.index, -span.end))
    out: List[Span] = []
    position = 0
    for span in spans:
        if span.index < position:
            return [Span(0, moc.length, "uint32_t", 1, "data")]
        if span.index > position:
            out.append(Span(position, span.index - position, "uint32_t", 1, "data"))
        if out and out[-1].type_name == "uint32_t" == span.type_name and out[-1].label == span.label and \
                out[-1].end == span.index:
            last = out.pop()
            span = Span(last.index, last.count + span.count, "uint32_t", 1, span.label)
        out.append(span)
        position = span.end
    if position > moc.length:
        return [Span(0, moc.length, "uint32_t", 1, "data")]
    if position < moc.length:
        out.append(Span(position, moc.length - position, "uint32_t", 1,
                        "end of data" if moc.length - position == 1 else "data"))
    return out
