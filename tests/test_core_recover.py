"""Search, link resolution and the analysis on synthetic images (every revision and layout)."""

from __future__ import annotations

import struct

import pytest

from qt_meta.core.errors import AnalysisCancelled, ParseError
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metaobject import Layout, parse_meta_object
from qt_meta.core.model import EXTERNAL, INTERNAL, NONE, RUNTIME, UNKNOWN, ClassRef, QtMetadata
from qt_meta.core.recover import AnalysisOptions, analyze_image, layouts_for_format, parse_class_at
from qt_meta.core.resolve import Resolver
from qt_meta.core.scan import WINDOW, find_headers, find_pointer_slots, header_pattern, plausible_header
from qt_meta.core.symbols import DATA, FUNCTION, Symbol, SymbolTable

from mocgen import FClass, FMethod, ImageBuilder, MocWriter, sample_class

QOBJECT = "_ZN7QObject16staticMetaObjectE"


def family(revision: int, ptrsize: int = 8, big: bool = False, layout=None):
    """QObject <- Counter <- Worker, plus a gadget, laid out as moc and a linker would."""
    builder = ImageBuilder(ptrsize=ptrsize, big_endian=big)
    layout = layout or (Layout.QT5 if revision <= 8 else Layout.QT6)
    if layout is Layout.QT6_INDIRECT:
        slot = builder.import_slot("__imp_" + QOBJECT)
        counter = builder.add_class(sample_class(), revision, layout, getter=builder.getter(slot, load=True))
        worker = builder.add_class(FClass("fx::Worker", signals=[FMethod("done")]), revision, layout,
                                   getter=builder.getter(counter.record))
    else:
        base = builder.extern(QOBJECT)
        counter = builder.add_class(sample_class(), revision, layout, superdata=base)
        worker = builder.add_class(FClass("fx::Worker", signals=[FMethod("done")]), revision, layout,
                                   superdata=counter.record)
    gadget = builder.add_class(FClass("Point", methods=[FMethod("length", "double")], flags=4), revision, layout)
    return builder, counter, worker, gadget


@pytest.mark.parametrize("revision", range(7, 14))
@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True)])
def test_analysis_of_every_revision(revision, ptrsize, big):
    builder, counter, worker, gadget = family(revision, ptrsize, big)
    md = analyze_image(builder.image(), symbols=builder.symbol_table())
    assert {c.name: c.address for c in md.classes} == {"Counter": counter.record, "fx::Worker": worker.record,
                                                       "Point": gadget.record}
    by_name = md.by_name
    assert (by_name["Counter"].superclass.kind, by_name["Counter"].superclass.name) == (EXTERNAL, "QObject")
    assert (by_name["fx::Worker"].superclass.kind, by_name["fx::Worker"].superclass.name) == (INTERNAL, "Counter")
    assert by_name["Point"].superclass.kind == NONE and by_name["Point"].kind == "gadget"
    assert md.children(by_name["Counter"]) == (by_name["fx::Worker"],)
    assert md.find("Nope") is None and len(md) == 3 and list(md) == list(md.classes)
    assert md.externals == ("QObject",) and md.revisions == (revision,)


@pytest.mark.parametrize("revision", [9, 12, 13])
def test_windows_layout(revision):
    builder, counter, worker, gadget = family(revision, layout=Layout.QT6_INDIRECT)
    for layouts in (layouts_for_format("PE"), None):
        md = analyze_image(builder.image(), symbols=builder.symbol_table(), arch="x86_64",
                           options=AnalysisOptions(layouts=layouts))
        by_name = md.by_name
        assert {c.name: c.address for c in md.classes} == {"Counter": counter.record, "fx::Worker": worker.record,
                                                           "Point": gadget.record}
        ref = by_name["Counter"].superclass
        assert (ref.kind, ref.name, ref.via) == (EXTERNAL, "QObject", "getter, import slot")
        ref = by_name["fx::Worker"].superclass
        assert (ref.kind, ref.name, ref.via) == (INTERNAL, "Counter", "getter")
        assert md.layouts == (Layout.QT6_INDIRECT,)


def test_layouts_for_format():
    assert layouts_for_format("PE") == (Layout.QT5, Layout.QT6_INDIRECT)
    assert layouts_for_format("ELF") == layouts_for_format("Mach-O") == (Layout.QT5, Layout.QT6)
    assert layouts_for_format("Raw") is None and layouts_for_format("") is None


def test_symbol_free_search_and_chain_following():
    builder, counter, worker, gadget = family(12)
    image = builder.image()
    # only search the data array of Worker: Counter is reached through Worker's superclass pointer
    ranges = [(worker.data, worker.data + 4 * len(worker.data_words))]
    md = analyze_image(image, scan_ranges=ranges)
    assert {c.name: c.found_by for c in md.classes} == {"fx::Worker": "search", "Counter": "superclass link"}
    assert md.by_name["Counter"].superclass.kind == UNKNOWN  # no symbol names the extern placeholder
    # the scan off: only symbols (a local staticMetaObject symbol) seed the search
    symbols = SymbolTable([Symbol(gadget.record, "_ZN5Point16staticMetaObjectE", DATA)])
    md = analyze_image(image, symbols=symbols, options=AnalysisOptions(scan=False))
    assert [(c.name, c.found_by) for c in md.classes] == [("Point", "symbol")]
    md = analyze_image(image, options=AnalysisOptions(scan=False, follow_links=False))
    assert md.classes == ()


def test_superclass_symbol_seed():
    builder, counter, worker, gadget = family(12)
    md = analyze_image(builder.image(), symbols=builder.symbol_table(), options=AnalysisOptions(scan=False))
    assert {c.name for c in md.classes} == {"Counter", "fx::Worker"}
    assert md.by_name["Counter"].found_by == "superclass symbol"


def test_related_links():
    builder = ImageBuilder()
    point = builder.add_class(FClass("Point", methods=[FMethod("length", "double")], flags=4), 12)
    holder = builder.add_class(FClass("Holder", slots=[FMethod("s")]), 12, related=[(point.record, 0), (0x5555, 0)])
    md = analyze_image(builder.image(), scan_ranges=[(holder.data, holder.data + 4)])
    related = md.by_name["Holder"].related
    assert [(r.kind, r.name) for r in related] == [(INTERNAL, "Point"), (UNKNOWN, "")]
    assert md.by_name["Point"].found_by == "related link"


def test_related_getter_links():
    builder = ImageBuilder()
    point = builder.add_class(FClass("Point", methods=[FMethod("length", "double")], flags=4), 12,
                              Layout.QT6_INDIRECT)
    getter = builder.getter(point.record)
    holder = builder.add_class(FClass("Holder", slots=[FMethod("s")]), 12, Layout.QT6_INDIRECT,
                               related=[(0, getter)])
    md = analyze_image(builder.image(), scan_ranges=[(holder.data, holder.data + 4)], arch="x86_64",
                       options=AnalysisOptions(layouts=(Layout.QT6_INDIRECT,)))
    assert [(r.kind, r.name, r.via) for r in md.by_name["Holder"].related] == [(INTERNAL, "Point", "getter")]
    assert md.by_name["Point"].found_by == "related getter"


def test_runtime_links():
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 8)
    gadget = builder.add_class(FClass("G", methods=[FMethod("m")], flags=4), 8)
    obj = builder.add_class(FClass("QObject", slots=[FMethod("deleteLater")]), 8)
    md = analyze_image(builder.image(), options=AnalysisOptions(runtime_links=True))
    assert md.by_name["Counter"].superclass.kind == RUNTIME
    assert md.by_name["G"].superclass.kind == NONE and md.by_name["QObject"].superclass.kind == NONE
    md = analyze_image(builder.image(writable_data=False), options=AnalysisOptions(runtime_links=True))
    assert md.by_name["Counter"].superclass.kind == NONE
    assert placed.record and gadget.record and obj.record


def test_choice_between_layouts_without_a_hint():
    # a QObject-like class without superclass: both Qt 6 layouts decode; the Qt 6 layout is preferred, and the
    # Windows layout when the other classes of the binary use superclass getters
    builder = ImageBuilder()
    builder.add_class(FClass("Root", slots=[FMethod("s")]), 12, Layout.QT6)
    assert [c.layout for c in analyze_image(builder.image()).classes] == [Layout.QT6]
    builder, counter, worker, gadget = family(12, layout=Layout.QT6_INDIRECT)
    md = analyze_image(builder.image(), symbols=builder.symbol_table(), arch="x86_64")
    assert md.by_name["Point"].layout is Layout.QT6_INDIRECT


def test_limits_duplicates_and_newer_revisions():
    builder = ImageBuilder()
    for _ in range(3):
        builder.add_class(FClass("Same", slots=[FMethod("s")]), 12)
    md = analyze_image(builder.image(), options=AnalysisOptions(max_classes=2))
    assert len(md.classes) == 2 and any("only the first 2" in w for w in md.warnings)
    md = analyze_image(builder.image())
    assert any("Same has 3 meta objects" in w for w in md.warnings)
    newer = ImageBuilder()
    placed = newer.add_class(FClass("Future", slots=[FMethod("s")]), 13)
    offset = placed.data - newer.rodata_base
    newer.rodata[offset:offset + 4] = struct.pack("<I", 14)
    assert analyze_image(newer.image()).classes == ()
    md = analyze_image(newer.image(), options=AnalysisOptions(allow_newer=True))
    assert [c.name for c in md.classes] == ["Future"] and any("newer" in w for w in md.warnings)


def test_overlapping_regions_are_reported():
    builder, counter, _w, _g = family(12)
    image = builder.image()
    regions = list(image.regions) + [Region(builder.rodata_base + 8, b"\0" * 4, "dup")]
    md = analyze_image(MemoryImage(regions, ptrsize=8), symbols=builder.symbol_table())
    assert any("overlaps" in w for w in md.warnings) and md.find("Counter") is not None


def test_read_write_execute_memory_is_searched():
    """A binary whose data sits in a read-write-execute segment (ld -N, firmware, RWX sections)."""
    builder, counter, worker, gadget = family(12)
    image = builder.image()
    merged_names = (".rodata", ".data", ".text")
    lo = min(r.start for r in image.regions if r.name in merged_names)
    hi = max(r.end for r in image.regions if r.name in merged_names)
    blob = bytearray(hi - lo)
    for region in image.regions:
        if region.name in merged_names:
            blob[region.start - lo:region.end - lo] = region.data
    rest = [r for r in image.regions if r.name not in merged_names]
    rwx = Region(lo, bytes(blob), "rwx", True, True, True)
    names = {c.name for c in analyze_image(image, symbols=builder.symbol_table()).classes}
    assert names == {"Counter", "fx::Worker", "Point"}
    only = MemoryImage([rwx] + rest, ptrsize=8)
    assert {c.name for c in analyze_image(only, symbols=builder.symbol_table()).classes} == names
    # beside a read-only code segment, the read-write-execute one is still searched (and the code is not)
    code = Region(0x1000, struct.pack("<Q", counter.data) + b"\xc3" * 8, "code", True, False, True)
    mixed = MemoryImage([code, rwx] + rest, ptrsize=8)
    assert {c.name for c in analyze_image(mixed, symbols=builder.symbol_table()).classes} == names
    assert find_pointer_slots(mixed, {counter.data}) == find_pointer_slots(only, {counter.data})


def test_cancellation_and_progress():
    builder, *_ = family(12)
    messages = []
    analyze_image(builder.image(), progress=messages.append)
    assert messages[0].startswith("Searching") and messages[-1].startswith("Resolving")
    with pytest.raises(AnalysisCancelled):
        analyze_image(builder.image(), should_cancel=lambda: True)
    calls = []

    def later() -> bool:
        calls.append(1)
        return len(calls) > 3

    with pytest.raises(AnalysisCancelled):
        analyze_image(builder.image(), should_cancel=later)


def test_parse_class_at():
    builder, counter, worker, gadget = family(12)
    cls = parse_class_at(builder.image(), worker.record, symbols=builder.symbol_table())
    assert cls.name == "fx::Worker" and cls.found_by == "address"
    assert (cls.superclass.kind, cls.superclass.address) == (UNKNOWN, counter.record)
    known = {counter.record: parse_meta_object(builder.image(), counter.record, Layout.QT6)}
    cls = parse_class_at(builder.image(), worker.record, known=known)
    assert (cls.superclass.kind, cls.superclass.name) == (INTERNAL, "Counter")
    with pytest.raises(ParseError, match="no meta object"):
        parse_class_at(builder.image(), worker.data)
    lenient = ImageBuilder()
    placed = lenient.add_class(FClass("bad name", slots=[FMethod("s")]), 12)
    assert parse_class_at(lenient.image(), placed.record, layouts=[Layout.QT6]).name == "bad name"


# --------------------------------------------------------------------------- scan


def test_header_pattern_and_plausibility():
    strings, words = MocWriter(12).build(sample_class())
    header = words[:14]
    assert plausible_header(header)
    assert header_pattern(False).search(struct.pack("<14I", *header))
    assert header_pattern(True).search(struct.pack(">14I", *header))
    assert not header_pattern(False).search(struct.pack("<14I", 6, *header[1:]))
    bad = list(header)
    bad[3] = 5  # an empty class-info table with an offset
    assert not plausible_header(bad)
    bad = list(header)
    bad[5] = 3  # methods overlapping the header
    assert not plausible_header(bad)
    bad = list(header)
    bad[12] = 0x10
    assert not plausible_header(bad)
    bad = list(header)
    bad[13] = 99
    assert not plausible_header(bad)


def test_find_headers_windows_and_alignment():
    strings, words = MocWriter(12).build(FClass("A", slots=[FMethod("s")]))
    blob = struct.pack(f"<{len(words)}I", *words)
    data = bytearray(WINDOW + 64)
    data[WINDOW - 8:WINDOW - 8 + len(blob)] = blob  # straddles the first window
    data[100 + 2:100 + 2 + len(blob)] = blob  # unaligned copy
    image = MemoryImage([Region(0x100000, bytes(data))])
    assert find_headers(image) == {0x100000 + WINDOW - 8: 12}
    with pytest.raises(AnalysisCancelled):
        find_headers(image, should_cancel=lambda: True)


def test_find_pointer_slots():
    image = MemoryImage([Region(0x1000, struct.pack("<4Q", 1, 0x2000, 3, 0x2000)),
                         Region(0x3000, struct.pack("<Q", 0x2000), executable=True)])
    assert find_pointer_slots(image, {0x2000}) == [(0x1008, 0x2000), (0x1018, 0x2000)]
    assert find_pointer_slots(image, []) == []
    flat = MemoryImage([Region(0x1000, struct.pack("<2Q", 0x2000, 0))])
    assert find_pointer_slots(flat, {0x2000}) == [(0x1000, 0x2000)]
    with pytest.raises(AnalysisCancelled):
        find_pointer_slots(image, {0x2000}, should_cancel=lambda: True)


# --------------------------------------------------------------------------- resolver


def test_resolver_pointers():
    builder, counter, worker, gadget = family(12)
    image = builder.image()
    parsed = {counter.record: parse_meta_object(image, counter.record, Layout.QT6)}
    slot = builder.import_slot("unnamed")
    builder.set_pointer(slot, counter.record)
    image = builder.image()
    symbols = SymbolTable(builder.symbols + [Symbol(0x7000, "_ZN5Local16staticMetaObjectE", DATA),
                                             Symbol(0x7008, "_ZN7Counter16staticMetaObjectE", FUNCTION)])
    resolver = Resolver(image, symbols, parsed)
    assert resolver.pointer(0) == ClassRef(NONE)
    assert resolver.pointer(counter.record) == ClassRef(INTERNAL, "Counter", counter.record, "pointer")
    assert resolver.pointer(builder.externs[QOBJECT]).kind == EXTERNAL
    assert resolver.pointer(slot).kind == UNKNOWN  # unnamed pointer slots are not followed
    assert resolver.pointer(0x7000) == ClassRef(INTERNAL, "Local", 0x7000, "pointer")
    assert resolver.pointer(0x7008) == ClassRef(INTERNAL, "Counter", counter.record, "pointer")
    assert resolver.pointer(0x123456).kind == UNKNOWN
    assert resolver.pointer(builder.text_base).kind == UNKNOWN


def test_resolver_getters():
    builder = ImageBuilder()
    slot = builder.import_slot("__imp_" + QOBJECT)
    counter = builder.add_class(sample_class(), 12, Layout.QT6_INDIRECT, getter=builder.getter(slot, load=True))
    image_parsed = {}
    null = builder.code(b"\x33\xc0\xc3")
    junk = builder.code(b"\x90\x90\x90")
    named_internal = builder.code(b"\x90")
    named_external = builder.code(b"\x90\x90")
    unnamed_load = builder.getter(builder.data_base + 0x400, load=True)
    symbols = builder.symbols + [
        Symbol(named_internal, "_ZN11QMetaObject16staticMetaObjectIL_ZN7Counter16staticMetaObjectEEEEPKS_v", FUNCTION),
        Symbol(named_external, "_ZN11QMetaObject16staticMetaObjectIL_ZN7QWidget16staticMetaObjectEEEEPKS_v",
               FUNCTION)]
    image = builder.image()
    image_parsed[counter.record] = parse_meta_object(image, counter.record, Layout.QT6_INDIRECT)
    resolver = Resolver(image, SymbolTable(symbols), image_parsed, "x86_64")
    assert resolver.superclass(image_parsed[counter.record]) == ClassRef(EXTERNAL, "QObject", slot,
                                                                        "getter, import slot")
    assert resolver.getter(null) == ClassRef(NONE, "", None, "getter returns null")
    assert resolver.getter(junk).via == "getter not decoded"
    assert resolver.getter(named_internal) == ClassRef(INTERNAL, "Counter", counter.record, "getter")
    assert resolver.getter(named_external) == ClassRef(EXTERNAL, "QWidget", named_external, "getter symbol")
    assert resolver.getter(unnamed_load).kind == UNKNOWN
    assert resolver.link(0, 0) == ClassRef(NONE)


def test_resolver_unreadable_related():
    builder = ImageBuilder()
    placed = builder.add_class(sample_class(), 12)
    builder.set_pointer(placed.record + 4 * 8, builder.data_base + len(builder.data) - 4)
    image = builder.image()
    parsed = parse_meta_object(image, placed.record, Layout.QT6, strict=False)
    resolver = Resolver(image, SymbolTable(), {placed.record: parsed})
    assert [r.via for r in resolver.related(parsed)] == ["unreadable related meta objects"]


def test_model_helpers():
    builder, counter, worker, gadget = family(12)
    md = analyze_image(builder.image(), symbols=builder.symbol_table())
    cls = md.by_name["fx::Worker"]
    assert cls.short_name == "Worker" and cls.identifier == "fx__Worker" and cls.qt_major == 6
    assert cls.qt_label == "Qt 6.6 to 6.8" and cls.superclass_name == "Counter" and cls.strings.get(0) == "fx::Worker"
    assert ClassRef(NONE).describe() == "none" and not ClassRef(NONE).known
    assert ClassRef(RUNTIME).describe().startswith("set at run time")
    assert ClassRef(RUNTIME, "QObject").describe() == "QObject (link written at run time)"
    assert ClassRef(UNKNOWN, "", 0x10, "x").describe() == "unresolved pointer 0x10 (x)"
    assert ClassRef(UNKNOWN).describe() == "unresolved pointer"
    assert ClassRef(EXTERNAL, "QObject", 1, "").describe() == "QObject (external)"
    assert ClassRef(INTERNAL, "A").describe() == "A"
    empty = QtMetadata((), 8, False)
    assert empty.externals == () and empty.revisions == () and empty.layouts == () and empty.stat("x") == 0
