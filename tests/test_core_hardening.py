"""Adversarial checks: randomized round trips against the moc writer, and hostile or oversized input.

The round-trip tests generate random classes, let the moc emulator in
``mocgen`` write them for every revision, pointer size and byte order, and
compare everything the analysis decodes with what was written (the
generator's own description is the oracle).  The other tests feed the
shapes a crafted binary could use against the parser (deep nesting, long
digit runs, overlapping tables, shared parameter blocks, strings that all
point at one long run of bytes) and check that each ends in the declared
error types, quickly and with bounded memory.
"""

from __future__ import annotations

import json
import os
import random
import struct
import time
from dataclasses import replace
from typing import List, Tuple

import pytest

from qt_meta.core import budget as budget_module
from qt_meta.core import constants as C
from qt_meta.core import report
from qt_meta.core import resolve
from qt_meta.core import signatures
from qt_meta.core import symbols as symbols_module
from qt_meta.core.budget import WorkBudget
from qt_meta.core.cgen import data_spans
from qt_meta.core.connect import (MAX_CANDIDATES, AddressUse, MethodIndex, MethodRef, StringUse, pair_address_uses,
                                  pair_string_uses)
from qt_meta.core.errors import AnalysisCancelled, LimitError, ParseError
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metacall import (MEDIUM, Abi, ActivateCall, Binding, DispatchCase, bind_dispatch, bind_signals,
                                   method_prototype)
from qt_meta.core.metaobject import MAX_RELATED, MAX_TOTAL_RELATED, Layout, parse_meta_object
from qt_meta.core.model import MAX_NAME_CHARS, MAX_TEXT_CHARS, QtMetadata
from qt_meta.core.moc import MAX_REFERENCED_CHARS, parse_moc_data
from qt_meta.core import recover
from qt_meta.core.recover import AnalysisOptions, analyze_image, parse_class_at
from qt_meta.core.report import (MAX_REPORT_CHARS, REPORT_TRUNCATED, class_comment, class_declaration,
                                 declarations_text, metadata_export, metadata_markdown, metadata_plaintext)
from qt_meta.core.signatures import MAX_TEMPLATE_DEPTH, parse_signal_slot, signature_key, type_key
from qt_meta.core.strings import read_qt5_strings, read_qt6_strings
from qt_meta.core.symbols import (DATA, ITANIUM, MSVC, MetaSymbol, Symbol, SymbolTable, mangling_scheme,
                                  meta_class_from_symbol)

from mocgen import FClass, FEnum, FMethod, FProperty, ImageBuilder, string_table
from qtfixtures import FIXTURES, load

#: Opt-in wall-clock bounds (``QT_META_PERF=1``): the default suite checks the work bounds functionally only.
PERF = bool(os.environ.get("QT_META_PERF"))

# --------------------------------------------------------------------------- randomized round trips

TYPES = ["int", "bool", "double", "QString", "QVariant", "QObject*", "void*", "qlonglong", "uint", "float",
         "QByteArray", "QStringList", "Mode", "fx::Channel", "QList<int>", "QMap<QString,QVariant>", "Point",
         "const char*", "QSizeF"]
SAFE_PROPERTY_FLAGS = (C.PROP_READABLE, C.PROP_WRITABLE, C.PROP_RESETTABLE, C.PROP_DESIGNABLE, C.PROP_SCRIPTABLE,
                       C.PROP_STORED, C.PROP_USER, C.PROP_CONSTANT, C.PROP_FINAL, C.PROP_STD_CPP_SET,
                       C.PROP_ENUM_OR_FLAG)


def _ident(rng: random.Random, prefix: str) -> str:
    return prefix + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz_") for _ in range(rng.randint(1, 8)))


def _random_methods(rng: random.Random, prefix: str, count: int, *, ret: bool) -> list:
    out = []
    for number in range(count):
        params = [(rng.choice(TYPES), _ident(rng, "p")) for _ in range(rng.randint(0, 4))]
        method = FMethod(f"{prefix}{number}_{_ident(rng, '')}", rng.choice(TYPES + ["void"] * 4) if ret else "void",
                         params, access=rng.choice(["public", "protected", "private"]),
                         tag=rng.choice(["", "", "Q_NOREPLY"]), revision=rng.choice([0, 0, 0, 1, 0xFF02]),
                         const=rng.random() < 0.3, scriptable=rng.random() < 0.2, compat=rng.random() < 0.1)
        out.append(method)
        if params and rng.random() < 0.25:  # a default argument: moc adds a clone without it
            out.append(FMethod(method.name, method.ret, params[:-1], method.access, method.tag, cloned=True,
                               revision=method.revision, const=method.const))
    return out


def random_class(rng: random.Random, revision: int, name: str) -> FClass:
    signals = _random_methods(rng, "sig", rng.randint(0, 4), ret=False)
    slots = _random_methods(rng, "slot", rng.randint(0, 4), ret=False)
    methods = _random_methods(rng, "inv", rng.randint(0, 3), ret=True)
    constructors = [FMethod("", "", [(rng.choice(TYPES), _ident(rng, "c")) for _ in range(rng.randint(0, 2))])
                    for _ in range(rng.randint(0, 2))]
    signal_names = [s.name for s in signals if not s.cloned]
    properties = []
    for number in range(rng.randint(0, 4)):
        flags = 0
        for bit in SAFE_PROPERTY_FLAGS:
            if rng.random() < 0.5:
                flags |= bit
        notify = rng.choice(signal_names) if signal_names and rng.random() < 0.5 else None
        unresolved = _ident(rng, "base") if notify is None and rng.random() < 0.3 else None
        properties.append(FProperty(f"prop{number}{_ident(rng, '')}", rng.choice(TYPES), flags, notify, unresolved,
                                    rng.choice([0, 0, 2, 0xFF03])))
    enums = []
    for number in range(rng.randint(0, 3)):
        wide = rng.random() < 0.4
        keys = [(f"K{number}_{k}", rng.getrandbits(64 if wide else 32)) for k in range(rng.randint(0, 5))]
        flag = rng.random() < 0.4
        enums.append(FEnum(f"E{number}", keys, enum_name=f"Ee{number}" if flag else None, flag=flag,
                           scoped=rng.random() < 0.5, wide=wide))
    infos = [(_ident(rng, "k"), _ident(rng, "v") + ' "q" \\') for _ in range(rng.randint(0, 2))]
    return FClass(name, signals, slots, methods, constructors, properties, enums, infos)


def _expected_property_flags(prop: FProperty, revision: int) -> int:
    flags = prop.flags
    if revision <= 8:
        if prop.notify or prop.notify_unresolved:
            flags |= C.PROP_NOTIFY
        if prop.revision:
            flags |= C.PROP_REVISIONED
    return flags


def check_class(spec: FClass, cls, revision: int) -> None:
    moc = cls.moc
    assert cls.name == spec.name and moc.revision == revision
    assert [(i.name, i.value) for i in moc.class_infos] == list(spec.infos)
    functions = list(spec.signals) + list(spec.slots) + list(spec.methods)
    kinds = ["signal"] * len(spec.signals) + ["slot"] * len(spec.slots) + ["method"] * len(spec.methods)
    assert moc.signal_count == len(spec.signals) and len(moc.methods) == len(functions)
    for method, want, kind in zip(moc.methods, functions, kinds):
        assert (method.name, method.kind, method.access, method.tag) == (want.name, kind, want.access, want.tag)
        assert [(a.type.name, a.name) for a in method.arguments] == list(want.params)
        assert method.return_name == want.ret
        assert method.cloned == want.cloned and method.revision == want.revision
        assert method.is_const == (want.const and revision >= 10)
        assert method.scriptable == want.scriptable and method.compatibility == want.compat
    assert len(moc.constructors) == len(spec.constructors)
    for ctor, want in zip(moc.constructors, spec.constructors):
        assert ctor.kind == "constructor" and ctor.return_type is None
        assert [(a.type.name, a.name) for a in ctor.arguments] == list(want.params)
    signal_names = [s.name for s in spec.signals]
    assert len(moc.properties) == len(spec.properties)
    for prop, want in zip(moc.properties, spec.properties):
        assert (prop.name, prop.type.name, prop.flags) == (want.name, want.type, _expected_property_flags(want,
                                                                                                         revision))
        assert prop.notify == (signal_names.index(want.notify) if want.notify else None)
        assert prop.notify_name == want.notify_unresolved
        assert prop.revision == want.revision
    assert len(moc.enumerators) == len(spec.enums)
    for enum, want in zip(moc.enumerators, spec.enums):
        wide = want.wide and revision >= 13
        assert enum.name == want.name and enum.is_64bit == wide
        assert enum.enum_name == ((want.enum_name or want.name) if revision >= 8 else want.name)
        assert (enum.is_flag, enum.is_scoped) == (want.flag, want.scoped)
        mask = (1 << 64) - 1 if wide else 0xFFFFFFFF
        assert [(k.name, k.value) for k in enum.keys] == [(n, v & mask) for n, v in want.keys]
    # the typed layout of the array covers it exactly, piece by piece (no overlap fallback)
    spans = data_spans(moc)
    assert spans[0].type_name == "QtMocHeader" and spans[-1].end == moc.length
    assert all(a.end == b.index for a, b in zip(spans, spans[1:]))
    assert not (len(spans) == 1 and spans[0].label == "data")
    text = class_declaration(cls)
    assert all(m.name in text for m in functions if not m.cloned)


@pytest.mark.parametrize("revision", range(7, 14))
@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True), (4, True)])
def test_random_classes_round_trip(revision, ptrsize, big):
    rng = random.Random(revision * 1000 + ptrsize * 10 + big)
    layouts = [Layout.QT5] if revision <= 8 else [Layout.QT6, Layout.QT6_INDIRECT]
    for layout in layouts:
        builder = ImageBuilder(ptrsize=ptrsize, big_endian=big)
        specs = [random_class(rng, revision, f"ns{n}::Cls{n}" if n % 2 else f"Cls{n}") for n in range(6)]
        for spec in specs:
            builder.add_class(spec, revision, layout)
        md = analyze_image(builder.image(), options=recover.AnalysisOptions(layouts=(layout,)))
        assert [c.name for c in md.classes] == [s.name for s in specs]
        for spec, cls in zip(specs, md.classes):
            assert cls.layout is layout
            check_class(spec, cls, revision)


# --------------------------------------------------------------------------- symbols and signatures


def test_long_digit_runs_in_symbol_names_are_not_names():
    for name in ("_ZN" + "1" * 5000 + "16staticMetaObjectE", "_ZN" + "9" * 200_000 + "staticMetaObject",
                 "__imp__ZN" + "7" * 4400 + "QObject16staticMetaObjectE"):
        assert meta_class_from_symbol(name) is None
    # a length prefix of up to six digits is still read
    assert meta_class_from_symbol("_ZN" + "000007QObject16staticMetaObjectE") == meta_class_from_symbol(
        "_ZN7QObject16staticMetaObjectE")


def test_mangling_scheme():
    assert mangling_scheme(["_ZN7QObject16staticMetaObjectE", "QObject::staticMetaObject"]) == ITANIUM
    assert mangling_scheme(["__imp___ZN7QObject16staticMetaObjectE"]) == ITANIUM            # MinGW i686 import
    assert mangling_scheme(["__ZN7QObject16staticMetaObjectE"]) == ITANIUM                  # Mach-O
    assert mangling_scheme(["__imp_?staticMetaObject@QObject@@2UQMetaObject@@B"]) == MSVC
    assert mangling_scheme(["?staticMetaObject@A@@2UQMetaObject@@B", "_ZN1A16staticMetaObjectE",
                            "?staticMetaObject@B@@2UQMetaObject@@B"]) == MSVC
    assert mangling_scheme(["QObject::staticMetaObject", "plain"]) is None
    assert mangling_scheme([]) is None


def test_deeply_nested_template_names_do_not_exhaust_the_stack():
    deep = "A<" * 5000 + "int" + ">" * 5000
    assert type_key(deep).startswith("A<A<")
    assert signature_key(f"f({deep})").startswith("f(A<")
    assert type_key("<" * 5000) and type_key(">" * 10) == ">" * 10
    # up to the depth cap, spellings Qt normalizes alike still share a key
    nested = "QList<" * (MAX_TEMPLATE_DEPTH - 1) + "unsigned int" + " >" * (MAX_TEMPLATE_DEPTH - 1)
    assert type_key(nested) == type_key(nested.replace("unsigned int", "uint").replace(" ", ""))
    assert type_key("const QMap<QString, QVector<qint64> > &") == "QMap<QString,QList<qlonglong>>"


def test_method_index_over_a_hostile_type_name():
    builder = ImageBuilder()
    evil = "A<" * 3000 + "int" + ">" * 3000
    builder.add_class(FClass("Evil", slots=[FMethod("s", params=[(evil, "x")])]), 12)
    md = analyze_image(builder.image())
    assert [c.name for c in md.classes] == ["Evil"]
    index = MethodIndex(md.classes)
    assert [r.signature for r in index.lookup(f"s({evil})", "1")] == [f"s({evil})"]


# --------------------------------------------------------------------------- strings


@pytest.mark.parametrize("qt5, reader", [(True, read_qt5_strings), (False, read_qt6_strings)])
def test_last_string_with_an_escaped_size_at_the_end_of_a_region(qt5, reader):
    strings = ["Cls", "Author", 'say "hi"']
    blob = string_table(strings, qt5, 8, False, sizes={2: len('say \\"hi\\"')})
    table = reader(MemoryImage([Region(0x1000, blob)]), 0x1000)  # nothing follows the table
    assert table.strings == tuple(strings)
    with pytest.raises(ParseError, match="not NUL-terminated|end of the mapped memory"):
        reader(MemoryImage([Region(0x1000, blob[:-1])]), 0x1000)  # the last terminator is missing


@pytest.mark.parametrize("qt5", [True, False])
def test_overlapping_strings_are_rejected(qt5):
    blob = bytearray(string_table(["Cls", "a", "b"], qt5, 8, False))
    if qt5:  # string 2 points back at string 1 (offsets are relative to each header)
        struct.pack_into("<q", blob, 2 * 24 + 16, struct.unpack_from("<q", blob, 24 + 16)[0] - 24)
    else:
        struct.pack_into("<I", blob, 2 * 8, struct.unpack_from("<I", blob, 8)[0])
    reader = read_qt5_strings if qt5 else read_qt6_strings
    with pytest.raises(ParseError, match="overlaps"):
        reader(MemoryImage([Region(0x1000, bytes(blob))]), 0x1000)


def test_strings_sharing_one_long_run_do_not_multiply_memory():
    count = 4096  # every string claims the same 1 MiB run: 4 GiB of text if it were decoded per string
    first = 8 * count
    offsets = b"".join(struct.pack("<II", first, 1 << 20) for _ in range(count))
    image = MemoryImage([Region(0x1000, offsets + b"A" * (1 << 20) + b"\0")])
    with pytest.raises(ParseError, match="overlaps"):
        read_qt6_strings(image, 0x1000)
    # a declared size far beyond the real string does not make the decoder copy that much
    small = MemoryImage([Region(0x1000, struct.pack("<II", 8, 1 << 20) + b"x\0" + b"y" * 64)])
    assert read_qt6_strings(small, 0x1000).strings == ("x",)


def test_cstring_reads_in_place():
    image = MemoryImage([Region(0x1000, b"abc\0" + b"z" * 100)])
    assert image.cstring(0x1000, 1 << 30) == b"abc"
    with pytest.raises(LimitError):
        image.cstring(0x1004, 10)
    with pytest.raises(ParseError, match="end of the mapped memory"):
        image.cstring(0x1004, 1000)
    with pytest.raises(ParseError, match="not mapped"):
        image.cstring(0x10, 4)
    view = image.view(0x1000, 3)
    assert bytes(view) == b"abc" and view.readonly
    with pytest.raises(ParseError):
        image.view(0x9000, 4)


# --------------------------------------------------------------------------- data arrays


def _shared_block_array(count: int, argc: int):
    strings = ["C", "m", "", "x"]
    header = [12, 0, 0, 0, count, 14, 0, 0, 0, 0, 0, 0, 0, 0]
    params_at = 14 + 6 * count
    entries = []
    for _ in range(count):
        entries += [1, argc, params_at, 2, 0x0A, 0]  # every slot points at the same parameter block
    words = header + entries + [43] + [2] * argc + [3] * argc + [0]
    image = MemoryImage([Region(0x1000, string_table(strings, False, 8, False)),
                         Region(0x100000, struct.pack(f"<{len(words)}I", *words))])
    return image, read_qt6_strings(image, 0x1000)


def test_shared_parameter_blocks_are_rejected_before_the_work_explodes():
    from qt_meta.core.moc import parse_moc_data
    image, table = _shared_block_array(65535, 128)  # 8.4 million ints to read if blocks could be shared
    for strict in (True, False):
        with pytest.raises(ParseError, match="overlap"):
            parse_moc_data(image, 0x100000, table, strict=strict)
    image, table = _shared_block_array(1, 3)  # one method, one block: valid
    assert [m.signature for m in parse_moc_data(image, 0x100000, table).methods] == ["m(int,int,int)"]


def test_overlapping_tables_are_rejected():
    from qt_meta.core.moc import parse_moc_data
    from mocgen import MocWriter
    strings, words = MocWriter(12).build(FClass("A", enums=[FEnum("E", [("X", 1), ("Y", 2)]),
                                                          FEnum("F", [("Z", 3), ("W", 4)])]))
    e_offset = words[9]
    words[e_offset + 5 + 4] = words[e_offset + 4]  # enum F reuses the key data of enum E
    words = words[:-5] + [0]  # and the array is cut to what the rest needs
    image = MemoryImage([Region(0x1000, string_table(strings, False, 8, False)),
                         Region(0x2000, struct.pack(f"<{len(words)}I", *words))])
    with pytest.raises(ParseError, match="overlap"):
        parse_moc_data(image, 0x2000, read_qt6_strings(image, 0x1000))


def test_records_sharing_tables_decode_them_once():
    builder = ImageBuilder()
    placed = builder.add_class(FClass("A", slots=[FMethod("s")]), 12)
    # a second record that points at the same string table and data array
    builder._align(builder.data, 16)
    twin = builder.data_base + len(builder.data)
    for value in (0, placed.stringdata, placed.data, placed.static_metacall, 0, 0, 0):
        builder.data += builder.ptr(value)
    image = builder.image()
    cache: dict = {}
    first = parse_meta_object(image, placed.record, Layout.QT6, cache=cache)
    second = parse_meta_object(image, twin, Layout.QT6, cache=cache)
    assert first.moc is second.moc and first.strings is second.strings
    # a remembered failure is raised anew (same message, fresh exception)
    bad = builder.data_base + len(builder.data)
    for value in (0, placed.data, placed.data, placed.static_metacall, 0, 0, 0):  # the data array as strings
        builder.data += builder.ptr(value)
    image = builder.image()
    errors = []
    for _ in range(2):
        with pytest.raises(ParseError) as info:
            parse_meta_object(image, bad, Layout.QT6, cache=cache)
        errors.append(info.value)
    assert errors[0] is not errors[1] and str(errors[0]) == str(errors[1])


# --------------------------------------------------------------------------- search bounds


def test_subclass_link_rounds_are_capped(monkeypatch):
    builder = ImageBuilder()
    base = builder.add_class(FClass("Base", slots=[FMethod("s")]), 12)
    previous = base.record
    for depth in range(6):
        previous = builder.add_class(FClass(f"D{depth}", slots=[FMethod("s")]), 12, superdata=previous).record
    image = builder.image()
    only_base = [(base.data, base.data + 4)]  # the header search sees the base class only
    full = analyze_image(image, scan_ranges=only_base)
    assert len(full.classes) == 7 and not [w for w in full.warnings if "rounds" in w]
    monkeypatch.setattr(recover, "MAX_LINK_ROUNDS", 3)
    capped = analyze_image(image, scan_ranges=only_base)
    assert [c.name for c in capped.classes] == ["Base", "D0", "D1", "D2"]
    assert [w for w in capped.warnings if "stopped after 3 rounds" in w]


# --------------------------------------------------------------------------- reports at scale


def _builder_with_room() -> ImageBuilder:
    builder = ImageBuilder(base=0x100000)
    builder.data_base = builder.rodata_base + 0x4000000
    builder.text_base = builder.rodata_base + 0x8000000
    builder.extern_base = builder.rodata_base + 0xC000000
    return builder


def test_long_inheritance_chains_in_any_order():
    builder = _builder_with_room()
    placed = [builder.add_class(FClass(f"D{i}", slots=[FMethod("s")]), 12) for i in range(3000)]
    for i in range(len(placed) - 1):  # D0 derives from D1, ... : every derived class comes first
        builder.set_pointer(placed[i].record, placed[i + 1].record)
    md = analyze_image(builder.image())
    assert len(md.classes) == 3000
    text = declarations_text(md)  # used to recurse once per level
    assert text.index("class D2999\n") < text.index("class D1500 : public D1501") < text.index("class D0 : public D1")
    assert "- D2999" in metadata_markdown(md, "chain")


def test_lookups_are_built_once_and_read_only():
    rng = random.Random(7)
    builder = ImageBuilder()
    placed = []
    for number in range(60):
        parent = rng.choice(placed).record if placed and rng.random() < 0.7 else 0
        placed.append(builder.add_class(FClass(f"C{number}", slots=[FMethod("s")]), 12, superdata=parent))
    md = analyze_image(builder.image())
    assert md.by_address is md.by_address and md.by_name is md.by_name
    with pytest.raises(TypeError):
        md.by_name["x"] = md.classes[0]  # type: ignore[index]
    for cls in md.classes:  # the children index agrees with a scan of every class
        brute = tuple(c for c in md.classes if c.superclass.kind == "internal" and c.superclass.address == cls.address)
        assert md.children(cls) == brute
    copy = QtMetadata(md.classes[:10], md.ptrsize, md.big_endian)
    assert len(copy.by_address) == 10 and copy == QtMetadata(md.classes[:10], md.ptrsize, md.big_endian)


# --------------------------------------------------------------------------- connections


def _index():
    builder = ImageBuilder()
    builder.add_class(FClass("A", signals=[FMethod("s1"), FMethod("s2"), FMethod("s3")],
                             slots=[FMethod("t1"), FMethod("t2")]), 12)
    return MethodIndex(analyze_image(builder.image()).classes)


S1, S2, S3 = (parse_signal_slot(f"2s{n}()".encode(), 0x900 + 0x10 * n) for n in (1, 2, 3))
T1, T2 = (parse_signal_slot(f"1t{n}()".encode(), 0x940 + 0x10 * n) for n in (1, 2))


def _pairs(edges):
    return [(e.signal_text, e.slot_text) for e in edges]


def test_string_pairs_follow_the_argument_order_when_the_call_is_known():
    index = _index()
    # x86 pushes right to left: the slot string is loaded first, at a lower address
    uses = [StringUse(0x100, 0x110, T1, 0x11B, 3), StringUse(0x100, 0x116, S1, 0x11B, 1),
            StringUse(0x100, 0x130, T2, 0x13B, 3), StringUse(0x100, 0x136, S2, 0x13B, 1)]
    edges, unpaired = pair_string_uses(uses, index)
    assert _pairs(edges) == [("SIGNAL(s1())", "SLOT(t1())"), ("SIGNAL(s2())", "SLOT(t2())")] and not unpaired
    assert edges[0].site == 0x116 and edges[0].sites == (0x110, 0x116)
    # signal-to-signal: the argument order decides the sender, whatever the load order
    forward = [StringUse(0x200, 0x230, S3, 0x240, 3), StringUse(0x200, 0x210, S1, 0x240, 1)]
    assert _pairs(pair_string_uses(forward, index)[0]) == [("SIGNAL(s1())", "SIGNAL(s3())")]
    # one call passing the same signal twice (to two arguments) is still a connection
    twice = [StringUse(0x300, 0x310, S1, 0x320, 1), StringUse(0x300, 0x310, S1, 0x320, 3)]
    assert _pairs(pair_string_uses(twice, index)[0]) == [("SIGNAL(s1())", "SIGNAL(s1())")]
    # disconnect(a, SIGNAL(s()), 0, 0) and a lone SLOT(): nothing to pair
    lone = [StringUse(0x400, 0x410, S2, 0x420, 1), StringUse(0x400, 0x430, T2, 0x440, 2)]
    edges, unpaired = pair_string_uses(lone, index)
    assert edges == [] and [u.string.text for u in unpaired] == ["SIGNAL(s2())", "SLOT(t2())"]


def test_positional_pairing_in_push_order():
    index = _index()
    uses = [StringUse(0x100, 0x110, T1), StringUse(0x100, 0x116, S1),
            StringUse(0x100, 0x130, T2), StringUse(0x100, 0x136, S2)]
    # assuming left-to-right argument setup pairs these wrongly; right to left gets both
    assert _pairs(pair_string_uses(uses, index, sender_first=False)[0]) == [
        ("SIGNAL(s1())", "SLOT(t1())"), ("SIGNAL(s2())", "SLOT(t2())")]
    forward = [StringUse(0x100, 0x110, S1), StringUse(0x100, 0x117, T1),
               StringUse(0x100, 0x140, S2), StringUse(0x100, 0x147, T2)]
    assert _pairs(pair_string_uses(forward, index)[0]) == [
        ("SIGNAL(s1())", "SLOT(t1())"), ("SIGNAL(s2())", "SLOT(t2())")]
    # known calls and positional uses mix; uses of other functions never pair
    mixed = [StringUse(0x100, 0x110, S1, 0x120, 1), StringUse(0x100, 0x118, T1, 0x120, 3),
             StringUse(0x200, 0x210, S2), StringUse(0x300, 0x214, T2)]
    edges, unpaired = pair_string_uses(mixed, index)
    assert _pairs(edges) == [("SIGNAL(s1())", "SLOT(t1())")] and len(unpaired) == 2


def test_index_of_method_comparisons_are_not_connections():
    metacall = 0x5000
    methods = {0x1000 + 0x10 * i: MethodRef("Counter", i, "signal", f"sig{i}()") for i in range(4)}
    methods[0x2000] = MethodRef("Display", 0, "slot", "show()")
    # qt_static_metacall compares _a[1] with &sig0 .. &sig3, one after the other
    uses = [AddressUse(metacall, metacall + 0x40 + 0x18 * i, 0x1000 + 0x10 * i) for i in range(4)]
    uses += [AddressUse(0x7000, 0x7010, 0x1000), AddressUse(0x7000, 0x7018, 0x2000)]  # a real connect
    edges = pair_address_uses(uses, methods, skip_functions={metacall})
    assert [(e.function, e.signal.label, e.slot.label) for e in edges] == [(0x7000, "Counter::sig0()",
                                                                            "Display::show()")]
    assert len(pair_address_uses(uses, methods)) == 3  # unfiltered, the comparisons look like two connects


def _pair_address_uses_oracle(uses, methods, max_gap=256):
    """The pairing rule by brute force over every pair of uses (the reference for the windowed version)."""
    ordered = sorted((u for u in uses if u.target in methods), key=lambda u: (u.function, u.site))
    consumed, out = set(), []
    for i, use in enumerate(ordered):
        if i in consumed or methods[use.target].kind != "signal":
            continue
        candidates = [(0 if methods[o.target].kind != "signal" else 1, abs(o.site - use.site), j)
                      for j, o in enumerate(ordered) if j != i and j not in consumed and o.function == use.function
                      and o.target != use.target and abs(o.site - use.site) <= max_gap]
        if candidates:
            _kind, _gap, j = min(candidates)
            consumed.update((i, j))
            out.append((use.function, min(use.site, ordered[j].site), use.target, ordered[j].target))
    return out


def test_windowed_address_pairing_matches_the_brute_force_rule():
    rng = random.Random(99)
    for _ in range(300):
        targets = list(range(0x1000, 0x1000 + 0x10 * rng.randint(1, 8), 0x10))
        methods = {t: MethodRef("C", n, rng.choice(["signal", "slot", "method"]), f"m{n}()")
                   for n, t in enumerate(targets)}
        uses = [AddressUse(rng.choice([0x100, 0x200, 0x300]), rng.randrange(0, 1200, 4), rng.choice(targets + [7]))
                for _ in range(rng.randint(0, 40))]
        uses = list({(u.function, u.site): u for u in uses}.values())  # one use per instruction
        got = [(e.function, e.site, e.signals[0].index, e.slots[0].index) for e in pair_address_uses(uses, methods)]
        want = [(f, s, methods[a].index, methods[b].index) for f, s, a, b in _pair_address_uses_oracle(uses, methods)]
        assert got == want


# --------------------------------------------------------------------------- method bindings and prototypes


def _class_with(methods=(), constructors=(), revision=12):
    builder = ImageBuilder()
    builder.add_class(FClass("C", methods=list(methods), constructors=list(constructors)), revision)
    return analyze_image(builder.image()).classes[0]


def test_construct_in_place_cases_name_constructors():
    cls = _class_with(constructors=[FMethod("", "", [("int", "x")])])
    construct = C.call_value("ConstructInPlace", 12)
    create = C.call_value("CreateInstance", 12)
    bindings = bind_dispatch(cls, [DispatchCase(construct, 0, (0x5000,)), DispatchCase(create, 0, (0x5000,))])
    assert [(b.address, b.role, b.member) for b in bindings] == [(0x5000, "constructor", "C")] * 2
    qt5 = _class_with(constructors=[FMethod("", "", [])], revision=8)
    assert bind_dispatch(qt5, [DispatchCase(10, 0, (0x6000,))]) == []  # 10 is IndexOfMethod in Qt 5


@pytest.mark.parametrize("abi, expected", [
    (Abi(ptrsize=8), "void* f(void* result, struct C* this, int32_t i)"),                  # SysV x86-64
    (Abi(ptrsize=8, msvc=True, long_size=4), "void* f(struct C* this, void* result, int32_t i)"),  # MSVC x64
    (Abi(ptrsize=4, msvc=True, thiscall=True, long_size=4),
     "void* __thiscall f(struct C* this, void* result, int32_t i)"),                       # MSVC x86
    (Abi(ptrsize=8, long_size=4), "void* f(void* result, struct C* this, int32_t i)"),      # MinGW x64 (Itanium)
    (Abi(ptrsize=4, thiscall=True, long_size=4), None),                                    # MinGW x86: not modelled
    (Abi(ptrsize=8, indirect_result_register=True), None),                                 # AArch64: result in x8
])
def test_class_returns_per_abi(abi, expected):
    cls = _class_with(methods=[FMethod("name", "QString", [("int", "i")])])
    assert method_prototype(cls, cls.moc.methods[0], abi) == expected


def test_class_parameters_per_abi():
    cls = _class_with(methods=[FMethod("set", "void", [("QString", "s")]), FMethod("at", "void", [("QModelIndex", "i")]),
                               FMethod("len", "void", [("QTextLength", "l")])])
    set_text, at, length = cls.moc.methods
    assert method_prototype(cls, set_text, Abi()) == "void f(struct C* this, void* s)"
    assert method_prototype(cls, set_text, Abi(msvc=True, long_size=4)) == "void f(struct C* this, void* s)"
    # 32-bit MSVC copies a by-value QString into the argument area: "QString" may be either
    assert method_prototype(cls, set_text, Abi(ptrsize=4, msvc=True, thiscall=True, long_size=4)) is None
    # trivially copyable classes travel by value differently from "const T &"
    assert method_prototype(cls, at, Abi()) is None and method_prototype(cls, length, Abi()) is None
    ctor = _class_with(constructors=[FMethod("", "", [("int", "x")])]).moc.constructors[0]
    mingw = Abi(ptrsize=8, long_size=4)
    assert method_prototype(_class_with(constructors=[FMethod("", "", [("int", "x")])]), ctor, mingw) == \
        "void f(struct C* this, int32_t x)"


# --------------------------------------------------------------------------- work bounds of one analysis


def _recording_budgets(monkeypatch) -> list:
    """Make the analysis keep every budget it creates in the returned list."""
    made = []

    class Recording(WorkBudget):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            made.append(self)

    monkeypatch.setattr(recover, "WorkBudget", Recording)
    return made


def test_work_budget_counters():
    budget = WorkBudget(ints=10, strings=1, chars=5)
    budget.take("ints", 10)
    budget.take("strings", 1)
    assert (budget.ints, budget.strings, budget.chars, budget.spent) == (0, 0, 5, None)
    with pytest.raises(LimitError, match="budget for ints is spent") as info:
        budget.take("ints", 1, 0x40)
    assert info.value.offset == 0x40 and budget.spent == "ints" and budget.ints == 0
    with pytest.raises(LimitError, match="budget for ints is spent"):  # once spent, nothing more of any kind
        budget.take("chars", 1)
    assert budget.chars == 5
    with pytest.raises(ValueError):
        WorkBudget().take("bytes", 1)
    default = WorkBudget()
    assert (default.ints, default.strings, default.chars) == (1 << 22, 1 << 22, 1 << 27)


def _long_string_image(methods: int = 300, argc: int = 128) -> MemoryImage:
    """A Qt 6 table ``["A", 1 MiB of "x"]``, a revision-12 array whose methods all share one parameter block
    naming the long string (types ``0x80000001``, names 1), and a record pointing at both."""
    strings = string_table(["A", "x" * (1 << 20)], False, 8, False)
    params_at = C.HEADER_SIZE + 6 * methods
    header = [12, 0, 0, 0, methods, C.HEADER_SIZE, 0, 0, 0, 0, 0, 0, 0, 0]
    words = header + [0, argc, params_at, 0, 0x0A, 0] * methods + [C.IS_UNRESOLVED_TYPE | 1] * (1 + argc) + \
        [1] * argc + [0]
    tail = bytes(4 * (methods * (6 + 1 + 2 * argc) + 64))  # mapped room for every block the methods charge
    record = struct.pack("<7Q", 0, 0x1000, 0x400000, 0, 0, 0, 0)
    return MemoryImage([Region(0x1000, strings, ".rodata"),
                        Region(0x400000, struct.pack(f"<{len(words)}I", *words) + tail, ".rodata.moc"),
                        Region(0x800000, record, ".data", writable=True)])


def test_one_long_string_referenced_many_times_is_capped():
    image = _long_string_image()
    table = read_qt6_strings(image, 0x1000)
    assert table.get(1) is table.get(1) and len(table.get(1)) == 1 << 20  # decoded once, shared by every lookup
    assert table.strings[1] is table.get(1)
    for strict in (True, False):  # 300 methods x 257 references of 1 MiB: 75 GiB of text without the cap
        with pytest.raises(LimitError, match="exceed 16 MiB"):
            parse_moc_data(image, 0x400000, table, strict=strict)
    md = analyze_image(image)
    assert md.classes == () and md.stat("records rejected") >= 1
    with pytest.raises(ParseError, match="no meta object"):
        parse_class_at(image, 0x800000)
    # the cap counts characters per reference: a real class refers to far less
    assert MAX_REFERENCED_CHARS == 1 << 24


def _shared_method_table_image(headers: int, methods: int, argc: int = 128) -> MemoryImage:
    """``headers`` data-array headers before one method table that all of them use (``methods`` methods of
    ``argc`` parameters, every parameter block in a zero region), with one record per header."""
    base = 0x400000
    table_at = 4096
    block = (table_at + 24 * methods) // 4 + 16  # parameter index (relative to each header) past the table
    blob = bytearray()
    for i in range(headers):
        blob += struct.pack("<14I", 12, 0, 0, 0, methods, (table_at - 56 * i) // 4, 0, 0, 0, 0, 0, 0, 0, 0)
    blob += bytes(table_at - len(blob))
    blob += struct.pack(f"<{6 * methods}I", *([0, argc, block, 0, 0, 0] * methods))
    blob += bytes(56 * headers + 4 * (C.HEADER_SIZE + (6 + 1 + 2 * argc) * methods + 64))
    records = b"".join(struct.pack("<7Q", 0, 0x1000, base + 56 * i, 0, 0, 0, 0) for i in range(headers))
    return MemoryImage([Region(0x1000, string_table(["A"], False, 8, False), ".rodata"),
                        Region(base, bytes(blob), ".rodata.moc"), Region(0x800000, records, ".data", writable=True)])


def test_headers_sharing_one_method_table_spend_the_analysis_budget(monkeypatch):
    # each header decodes as a class of its own; the budget is scaled down to keep the test fast (the
    # defaults are checked against every fixture below)
    monkeypatch.setattr(budget_module, "MAX_WORK_INTS", 1 << 17)
    made = _recording_budgets(monkeypatch)
    image = _shared_method_table_image(40, 40)
    single = parse_moc_data(image, 0x400000, read_qt6_strings(image, 0x1000))
    assert len(single.methods) == 40 and all(len(m.arguments) == 128 for m in single.methods)
    md = analyze_image(image)
    arguments = sum(len(m.arguments) for c in md.classes for m in c.moc.methods)
    assert 0 < len(md.classes) < 40 and arguments < WorkBudget().ints
    assert recover.BUDGET_NOTE in md.warnings and md.warnings.count(recover.BUDGET_NOTE) == 1
    assert made[0].spent == "ints"


@pytest.mark.parametrize("name", FIXTURES)
def test_fixtures_fit_the_default_budget(name, monkeypatch):
    made = _recording_budgets(monkeypatch)
    fx = load(name)
    md = analyze_image(fx.image(), symbols=fx.symbols(), options=AnalysisOptions(layouts=fx.layouts,
                                                                                 runtime_links=fx.windows),
                       arch=fx.arch)
    assert md.classes and recover.BUDGET_NOTE not in md.warnings
    assert made[0].spent is None and made[0].ints > WorkBudget().ints // 2


def test_string_tables_sharing_one_offset_array_cost_at_most_the_budget(monkeypatch):
    # tables at A + 8k reuse one offset array (entry j: offset 8M + 2j, size 1) and one run of "a\0":
    # table k decodes about M - 5k strings before it runs off the characters, M^2 / 40 in all without a budget
    monkeypatch.setattr(budget_module, "MAX_WORK_STRINGS", 1 << 16)
    made = _recording_budgets(monkeypatch)
    count = 1 << 15
    base = 0x100000
    tables = b"".join(struct.pack("<II", 8 * count + 2 * j, 1) for j in range(count)) + b"a\0" * count
    header = struct.pack("<15I", 12, *([0] * 14))  # class name 0, no tables, the end marker
    records = b"".join(struct.pack("<7Q", 0, base + 8 * k, 0x800000, 0, 0, 0, 0) for k in range(0, count, 4))
    image = MemoryImage([Region(base, tables, ".rodata"), Region(0x800000, header, ".rodata.moc"),
                         Region(0x900000, records, ".data", writable=True)])
    started = time.perf_counter()
    md = analyze_image(image)
    elapsed = time.perf_counter() - started
    if PERF:
        assert elapsed < 30
    decoded = WorkBudget().strings - made[0].strings
    assert 0 < decoded <= WorkBudget().strings and made[0].spent == "strings"
    assert recover.BUDGET_NOTE in md.warnings
    assert [c.name for c in md.classes] == ["a"]  # the table at A itself is valid


def test_cancellation_is_polled_before_every_attempt(monkeypatch):
    builder = ImageBuilder()
    placed = builder.add_class(FClass("A", slots=[FMethod("s")]), 12)
    builder._align(builder.data, 8)
    for _ in range(1100):  # more pointer hits than the hit loop polls for
        builder.data += builder.ptr(placed.data)
    image = builder.image()
    calls = []
    original = recover.parse_meta_object

    def counting(*args, **kwargs):
        calls.append(args[1])
        return original(*args, **kwargs)

    monkeypatch.setattr(recover, "parse_meta_object", counting)
    with pytest.raises(AnalysisCancelled):
        analyze_image(image, should_cancel=lambda: len(calls) >= 2)
    assert 2 <= len(calls) <= 4


# --------------------------------------------------------------------------- symbol names at scale


def test_itanium_scan_is_exact_and_linear():
    # a failed chain must not hide a later chain that starts inside it: resuming the scan where the failed
    # chain stopped would lose this class
    assert meta_class_from_symbol("_ZN5_ZN7QObject16staticMetaObjectE") == MetaSymbol("QObject", False)
    suffix = "Y_ZN7QObject16staticMetaObjectE"  # every chain of the "_ZN3" run fails just before the suffix
    started = time.perf_counter()
    assert meta_class_from_symbol("_ZN3" * 1000 + suffix) == MetaSymbol("QObject", False)
    assert meta_class_from_symbol("_ZN3" * 50_000 + suffix) is None  # longer than MAX_SYMBOL_NAME
    assert next(symbols_module._itanium_classes("_ZN3" * 50_000 + suffix)) == "QObject"
    elapsed = time.perf_counter() - started
    if PERF:
        assert elapsed < 10  # each start re-walked the run: minutes for the last name
    assert symbols_module.MAX_SYMBOL_NAME == 4096
    assert meta_class_from_symbol(" " * 4000 + "QObject::staticMetaObject") == MetaSymbol("QObject", False)
    assert meta_class_from_symbol(" " * 5000 + "QObject::staticMetaObject") is None


def test_symbol_table_recognizes_each_name_once(monkeypatch):
    calls = []
    original = symbols_module.meta_class_from_symbol

    def counting(name):
        calls.append(name)
        return original(name)

    monkeypatch.setattr(symbols_module, "meta_class_from_symbol", counting)
    qobject = Symbol(0x10, "_ZN7QObject16staticMetaObjectE", DATA)
    table = SymbolTable([qobject, Symbol(0x10, "other", DATA), qobject])
    assert len(calls) == 2
    for _ in range(5):
        assert table.meta_class_at(0x10) == (MetaSymbol("QObject", False), qobject)
        assert table.meta_class_at(0x20) is None
    assert [m.class_name for m, _s in table.meta_symbols()] == ["QObject", "QObject"]
    assert len(calls) == 2


# --------------------------------------------------------------------------- related meta objects at scale

RELATED_RODATA = 0x100000
RELATED_DATA = 0x400000
RELATED_TEXT = 0x600000
RELATED_NOTE = "related meta objects beyond the first {} links of this analysis were not resolved"
SEARCH_NOTE = "the search followed the first {} related meta-object links; later related links were not followed"


def _minimal_arrays(count: int, revision: int, qt5: bool) -> Tuple[bytearray, List[int]]:
    """A one-string table ("A") and ``count`` data arrays of ``revision`` with every table empty."""
    rodata = bytearray(string_table(["A"], qt5, 8, False))
    arrays = []
    for _ in range(count):
        rodata += bytes(-len(rodata) % 8)
        arrays.append(RELATED_RODATA + len(rodata))
        rodata += struct.pack("<15I", revision, *([0] * 14))  # the header and the end-of-data marker
    return rodata, arrays


def _related_image(count: int, *, distinct: bool = False, entries: int = 255) -> Tuple[MemoryImage, List[int]]:
    """``count`` Qt 5 records (x64) that share one string table and each have a minimal revision-7 data array
    of their own, with relatedMetaObjects pointing at one shared array of ``entries`` links (``distinct``: one
    array per record).  Every link names one of the records.  Returns the image and the record addresses."""
    rodata, arrays = _minimal_arrays(count, 7, True)
    tables = count if distinct else 1
    span = 8 * (entries + 1)
    records = [RELATED_DATA + tables * span + 48 * i for i in range(count)]
    data = bytearray()
    for table in range(tables):
        data += struct.pack(f"<{entries + 1}Q", *[records[(table + j) % count] for j in range(entries)], 0)
    for i in range(count):
        related = RELATED_DATA + (i if distinct else 0) * span
        data += struct.pack("<6Q", 0, RELATED_RODATA, arrays[i], 0, related, 0)
    image = MemoryImage([Region(RELATED_RODATA, bytes(rodata), ".rodata"),
                         Region(RELATED_DATA, bytes(data), ".data", writable=True)])
    return image, records


def _related_refs(md: QtMetadata) -> int:
    return sum(len(cls.related) for cls in md.classes)


def _cap_related(monkeypatch, limit: int) -> None:
    monkeypatch.setattr(resolve, "MAX_TOTAL_RELATED", limit)
    monkeypatch.setattr(recover, "MAX_TOTAL_RELATED", limit)


def _counting(monkeypatch, module, name: str) -> list:
    """Record the first argument of every call of ``module.name``."""
    calls: list = []
    original = getattr(module, name)

    def counting(*args, **kwargs):
        calls.append(args[1] if len(args) > 1 else args[0])
        return original(*args, **kwargs)

    monkeypatch.setattr(module, name, counting)
    return calls


def test_records_sharing_one_related_array_are_capped(monkeypatch):
    image, records = _related_image(2000)  # 510,000 related links before the cap: about 72 MiB of references
    links = _counting(monkeypatch, resolve.Resolver, "link")
    _cap_related(monkeypatch, 1000)
    started = time.process_time()
    md = analyze_image(image)
    assert len(md.classes) == 2000 and _related_refs(md) == 1000
    assert len(links) == 255  # the shared array is resolved once, not once per class
    assert [w for w in md.warnings if "related" in w] == [RELATED_NOTE.format(1000)]
    exported = metadata_export(md)
    assert sum(len(cls["related"]) for cls in exported["classes"]) == 1000
    elapsed = time.process_time() - started
    if PERF:
        assert elapsed < 30  # an algorithmic bound, not a benchmark
    # the classes before the cap keep every link, unchanged
    first = md.classes[0]
    assert [(r.kind, r.name, r.address, r.via) for r in first.related] == [("internal", "A", address, "pointer")
                                                                           for address in records[:255]]
    assert [len(cls.related) for cls in md.classes[:5]] == [255, 255, 255, 235, 0]


def test_the_default_related_cap():
    assert MAX_TOTAL_RELATED == 1 << 16 and MAX_RELATED == 256
    md = analyze_image(_related_image(400)[0])  # 102,000 links
    assert _related_refs(md) == MAX_TOTAL_RELATED
    assert RELATED_NOTE.format(MAX_TOTAL_RELATED) in md.warnings
    small = analyze_image(_related_image(200)[0])  # 51,000 links: below the cap, nothing is cut
    assert _related_refs(small) == 200 * 255 and not [w for w in small.warnings if "related" in w]


def test_records_with_distinct_related_arrays_are_capped(monkeypatch):
    image, _records = _related_image(400, distinct=True)  # 102,000 links in 400 arrays
    reads = _counting(monkeypatch, recover, "read_related_partial")
    links = _counting(monkeypatch, resolve.Resolver, "link")
    _cap_related(monkeypatch, 1000)
    md = analyze_image(image)
    assert len(md.classes) == 400 and _related_refs(md) == 1000
    assert len(links) <= 1000 + 1  # the arrays past the cap are not resolved at all
    assert len(reads) <= 1000 // 255 + 1  # nor read by the search once its allowance is spent
    assert [w for w in md.warnings if "related" in w] == [SEARCH_NOTE.format(1000), RELATED_NOTE.format(1000)]


def _getter(target: int, at: int) -> bytes:
    """x86-64 ``lea rax, [rip+target]; ret`` placed at ``at``."""
    return bytes([0x48, 0x8D, 0x05]) + struct.pack("<i", target - (at + 7)) + b"\xc3"


def test_related_getters_are_decoded_once_per_array(monkeypatch):
    count = 300
    rodata, arrays = _minimal_arrays(count, 12, False)
    span = 16 * 256  # 255 (direct, getter) pairs and the null pair
    records = [RELATED_DATA + span + 64 * i for i in range(count)]
    getters = [RELATED_TEXT + 16 * i for i in range(8)]
    text = b"".join(_getter(records[i], address).ljust(16, b"\xcc") for i, address in enumerate(getters))
    data = bytearray()
    for j in range(255):
        data += struct.pack("<2Q", 0, getters[j % len(getters)])
    data += bytes(16)
    for i in range(count):
        data += struct.pack("<8Q", 0, 0, RELATED_RODATA, arrays[i], 0, RELATED_DATA, 0, 0)
    image = MemoryImage([Region(RELATED_RODATA, bytes(rodata), ".rodata"),
                         Region(RELATED_DATA, bytes(data), ".data", writable=True),
                         Region(RELATED_TEXT, text, ".text", executable=True)])
    resolved = _counting(monkeypatch, resolve, "decode_getter")
    searched = _counting(monkeypatch, recover, "decode_getter")
    _cap_related(monkeypatch, 1000)
    md = analyze_image(image, arch="x86_64", options=AnalysisOptions(layouts=(Layout.QT6_INDIRECT,)))
    assert len(md.classes) == count and _related_refs(md) == 1000
    assert {(r.kind, r.via) for cls in md.classes for r in cls.related} == {("internal", "getter")}
    assert [r.address for r in md.classes[0].related[:8]] == records[:8]
    assert len(searched) == 255 and len(resolved) == 255  # 300 x 255 each before


def test_mutated_related_links_stay_capped(monkeypatch):
    _cap_related(monkeypatch, 100)
    count, entries = 8, 32
    image, records = _related_image(count, distinct=True, entries=entries)  # 256 links before the cap
    rodata, data = image.regions
    span = 8 * (entries + 1)
    arrays = count * span
    base = bytearray(data.data)
    for table in range(count):  # past the first four, links lead to data that is no meta object (fewer
        for j in range(4, entries):  # pointers to records keep the subclass-link search, and the test, fast)
            struct.pack_into("<Q", base, table * span + 8 * j, RELATED_RODATA + 8 * (j % 5))
    long_at = data.end  # an array longer than MAX_RELATED (unreadable), then its null entry
    full = bytes(base) + struct.pack(f"<{MAX_RELATED + 5}Q", *([RELATED_RODATA] * (MAX_RELATED + 4)), 0)
    field = 4 * 8  # relatedMetaObjects in a Qt 5 record
    rng = random.Random(6161)
    capped = decoded = 0
    for _ in range(2000):
        blob = bytearray(full)
        for _ in range(rng.randint(1, 4)):
            record = rng.choice(records)
            target = rng.choice([0, RELATED_DATA, RELATED_DATA + span * rng.randrange(count), long_at, record,
                                 record + 8, rng.choice(records), RELATED_DATA + rng.randrange(len(full)),
                                 RELATED_DATA + len(full) - 8, RELATED_DATA + len(full) - 4, rng.getrandbits(64),
                                 0x99990000])
            struct.pack_into("<Q", blob, record - RELATED_DATA + field, target)
        for _ in range(rng.randint(0, 8)):  # bit flips in the arrays
            position = rng.choice([rng.randrange(arrays), len(data.data) + rng.randrange(len(full) - len(data.data))])
            blob[position] ^= 1 << rng.randrange(8)
        if rng.random() < 0.3:  # an array loses its null entry and runs into the next one
            struct.pack_into("<Q", blob, span * rng.randrange(count) + 8 * entries, rng.choice(records))
        if rng.random() < 0.1:  # cut at the end of the region
            del blob[rng.randrange(len(blob)):]
        mutated = MemoryImage([rodata, Region(RELATED_DATA, bytes(blob), ".data", writable=True)])
        try:
            md = analyze_image(mutated)
        except ParseError:  # (LimitError included) the only error the core may raise
            continue
        decoded += 1
        total = _related_refs(md)
        assert total <= 100
        capped += total == 100
        assert RELATED_NOTE.format(100) not in md.warnings or total == 100  # the note means the cap was reached
        json.dumps(metadata_export(md))
    assert decoded > 1500 and capped > 100  # the mutations reach the cap, and most images still decode


# --------------------------------------------------------------------------- long names in reports

LONG = 1 << 20  # the longest string a table may hold
REPORT_SLACK = 64 * 1024
PUBLIC = 0x02  # method access


def _qt6_image(strings: List[str], arrays: List[List[int]]) -> MemoryImage:
    """A Qt 6 string table, the revision-12 data ``arrays`` and one Qt 6 record per array (all sharing the table
    and one qt_static_metacall)."""
    blob = bytearray()
    starts = []
    for words in arrays:
        blob += bytes(-len(blob) % 8)
        starts.append(0x400000 + len(blob))
        blob += struct.pack(f"<{len(words)}I", *words)
    records = b"".join(struct.pack("<7Q", 0, 0x100000, start, 0x700000, 0, 0, 0) for start in starts)
    return MemoryImage([Region(0x100000, string_table(strings, False, 8, False), ".rodata"),
                        Region(0x400000, bytes(blob), ".rodata.moc"),
                        Region(0x700000, b"\x55\xc3" + bytes(14), ".text", executable=True),
                        Region(0x800000, records, ".data", writable=True)])


def _constructor_array(count: int) -> List[int]:
    """Class name: string 0; ``count`` constructors without parameters whose name and tag are string 1."""
    blocks = C.HEADER_SIZE + 6 * count
    entries: List[int] = []
    for i in range(count):
        entries += [1, 0, blocks + i, 1, C.METHOD_CONSTRUCTOR | PUBLIC, 0]
    return [12, 0, 0, 0, 0, 0, 0, 0, 0, 0, count, C.HEADER_SIZE, 0, 0] + entries + [0] * count + [0]


def _notify_array(count: int) -> List[int]:
    """Class "C" (string 0) with one signal named by string 1 and ``count`` properties named by string 2 whose
    NOTIFY is that signal (the signal's name is referenced once, printed once per property)."""
    flags = C.PROP_READABLE | C.PROP_DESIGNABLE | C.PROP_SCRIPTABLE | C.PROP_STORED
    header = [12, 0, 0, 0, 1, C.HEADER_SIZE, count, C.HEADER_SIZE + 7, 0, 0, 0, 0, 0, 1]
    return header + [1, 0, C.HEADER_SIZE + 6, 2, C.METHOD_SIGNAL | PUBLIC, 0] + [43] + [2, 2, flags, 0, 0] * count + [0]


def _long_property_array() -> List[int]:
    """Class "C" with 15 properties named by string 1 (read, written, reset and bindable: five prints each)."""
    flags = (C.PROP_READABLE | C.PROP_WRITABLE | C.PROP_RESETTABLE | C.PROP_STD_CPP_SET | C.PROP_DESIGNABLE |
             C.PROP_SCRIPTABLE | C.PROP_STORED | C.PROP_BINDABLE)
    return [12, 0, 0, 0, 0, 0, 15, C.HEADER_SIZE, 0, 0, 0, 0, 0, 0] + [1, 2, flags, 0xFFFFFFFF, 0] * 15 + [0]


def _analyze_qt6(image: MemoryImage) -> QtMetadata:
    return analyze_image(image, options=AnalysisOptions(layouts=(Layout.QT6,)))


def _assert_reports_bounded(md: QtMetadata, *, truncated: bool) -> None:
    texts = (metadata_markdown(md, "R"), metadata_plaintext(md, "R"), declarations_text(md))
    for text in texts:
        assert len(text) <= MAX_REPORT_CHARS + REPORT_SLACK
        assert (REPORT_TRUNCATED in text) == truncated
    assert texts[0].rstrip().endswith(REPORT_TRUNCATED) == truncated
    assert texts[2].rstrip().endswith(f"// {REPORT_TRUNCATED}") == truncated  # still C++: a comment
    assert len(json.dumps(metadata_export(md))) < 16 << 20
    for cls in md.classes:
        assert all(len(line) <= MAX_NAME_CHARS + 128 for line in class_comment(cls))


def test_constructor_lines_do_not_repeat_a_long_class_name():
    started = time.process_time()
    md = _analyze_qt6(_qt6_image(["A" * LONG, ""], [_constructor_array(4096)]))
    [cls] = md.classes
    assert len(cls.name) == LONG and len(cls.moc.constructors) == 4096 and not md.warnings
    _assert_reports_bounded(md, truncated=True)  # 4 GiB of constructor lines per text before
    clipped = "A" * MAX_NAME_CHARS + "..."
    assert f"\n### {clipped}\n" in metadata_markdown(md, "R")
    assert f"    Q_INVOKABLE {clipped}();" in class_declaration(cls).splitlines()
    assert class_comment(cls)[0] == f"Q_OBJECT {clipped}"
    exported = metadata_export(md)["classes"][0]
    assert exported["name"] == clipped and exported["constructors"][0]["declaration"] == f"{clipped}()"
    ctor = Binding(cls.static_metacall, cls.name, "constructor", cls.short_name, MEDIUM, "qt_static_metacall case 0",
                   cls.moc.constructors[0])
    assert len(ctor.describe()) <= MAX_TEXT_CHARS + 3
    elapsed = time.process_time() - started
    if PERF:
        assert elapsed < 30  # an algorithmic bound, not a benchmark


def test_notify_references_to_a_long_signal_name_are_capped():
    started = time.process_time()
    md = _analyze_qt6(_qt6_image(["C", "s" * LONG, ""], [_notify_array(4096)]))
    [cls] = md.classes
    assert len(cls.moc.properties) == 4096 and {p.notify for p in cls.moc.properties} == {0}
    _assert_reports_bounded(md, truncated=True)
    line = class_declaration(cls).splitlines()[4]
    assert line == f"    Q_PROPERTY(int  READ  NOTIFY {'s' * MAX_NAME_CHARS}...)"
    notify = metadata_export(md)["classes"][0]["properties"][0]["notify"]
    assert notify == "s" * MAX_NAME_CHARS + "...()"
    elapsed = time.process_time() - started
    if PERF:
        assert elapsed < 30


def test_one_long_property_name_shared_by_many_arrays_is_capped():
    started = time.process_time()
    md = _analyze_qt6(_qt6_image(["C", "p" * LONG], [_long_property_array()] * 8))
    assert len(md.classes) == 8 and all(len(c.moc.properties) == 15 for c in md.classes)
    _assert_reports_bounded(md, truncated=False)  # 600 MiB per text before: five prints of 1 MiB per property
    name = "p" * MAX_NAME_CHARS + "..."
    capital = "P" + name[1:]
    assert (f"    Q_PROPERTY(int {name} READ {name} WRITE set{capital} RESET reset{capital} BINDABLE "
            f"bindable{capital})") in class_declaration(md.classes[0]).splitlines()
    elapsed = time.process_time() - started
    if PERF:
        assert elapsed < 30


def test_a_cut_report_stops_building_member_lines(monkeypatch):
    md = _analyze_qt6(_qt6_image(["A" * LONG, ""], [_constructor_array(4096)]))
    lines = _counting(monkeypatch, report, "_method_line")
    monkeypatch.setattr(report, "MAX_REPORT_CHARS", 1 << 16)
    texts = (metadata_markdown(md, "R"), metadata_plaintext(md, "R"), declarations_text(md))
    assert all(len(text) <= (1 << 16) + 1024 and REPORT_TRUNCATED in text for text in texts)
    assert len(lines) <= 3 * ((1 << 16) // MAX_NAME_CHARS + 1)  # each line is over 1 KiB: the loops stop early
    assert len(class_declaration(md.classes[0], limit=4096)) <= 4096 + 32
    assert class_declaration(md.classes[0], limit=4096).endswith("\n// ... (truncated)")


def test_real_names_are_printed_in_full():
    name = "n" * MAX_NAME_CHARS  # as long as a name may be and still printed unchanged
    md = _analyze_qt6(_qt6_image([name, ""], [_constructor_array(3)]))
    text = class_declaration(md.classes[0])
    assert f"class {name}\n" in text and text.count(f"Q_INVOKABLE {name}();") == 3 and "..." not in text
    assert REPORT_TRUNCATED not in metadata_markdown(md, "R")


# --------------------------------------------------------------------------- connections at scale


def test_ambiguous_signature_does_not_multiply_with_connect_sites():
    builder = ImageBuilder()
    builder.add_class(FClass("S", signals=[FMethod("a")] * 5000), 7)  # one signature, 5,000 methods
    md = analyze_image(builder.image())
    assert [len(c.moc.signals) for c in md.classes] == [5000]
    index = MethodIndex(md.classes)
    signal, slot = parse_signal_slot(b"2a()", 0x9000), parse_signal_slot(b"1a()", 0x9010)
    uses = [StringUse(0x1000, 20 * i, signal) for i in range(2000)] + \
        [StringUse(0x1000, 20 * i + 7, slot) for i in range(2000)]
    edges, unpaired = pair_string_uses(uses, index)
    assert len(edges) == 2000 and not unpaired
    for edge in edges:  # each edge held all 5,000 candidates per side before (about 1 MiB per edge)
        assert len(edge.signals) == len(edge.slots) == MAX_CANDIDATES + 1
        assert edge.signal_count == edge.slot_count == 5000 and edge.signal is None and edge.slot is None
        assert "ambiguous: 5000 classes" in edge.describe()
    assert sum(len(e.signals) + len(e.slots) for e in edges) <= 2 * (MAX_CANDIDATES + 1) * len(edges)
    exported = metadata_export(md, edges=edges)["connections"]
    assert {(len(c["signal_candidates"]), c["signal_candidate_count"]) for c in exported} == {(5, 5000)}


# --------------------------------------------------------------------------- shared tables in the export


def _empty_array() -> List[int]:
    """Class "C" (string 0) with no members: the header and the end-of-data marker."""
    return [12] + [0] * 14


def test_a_string_table_shared_by_many_classes_is_exported_once():
    md = _analyze_qt6(_qt6_image(["C", "x" * LONG], [_empty_array()] * 64))
    assert len(md.classes) == 64 and {cls.record.stringdata for cls in md.classes} == {0x100000}
    data = metadata_export(md)
    text = json.dumps(data)
    assert len(text) < 2 * LONG  # 64 MiB before: each class carried its own copy of the 1 MiB string
    assert text.count("x" * LONG) == 1  # the table is written once, its strings in full
    [table] = data["string_tables"]
    assert table == {"address": 0x100000, "kind": "qt6", "strings": ["C", "x" * LONG]}
    assert all(c["tables"]["stringdata"] == 0x100000 and c["tables"]["string_table"] == 0 and
               c["tables"]["strings"] == 2 for c in data["classes"])
    assert all("strings" not in c for c in data["classes"])


#: Class "C" (string 0) with one class info: name string 1, value string 2.
_CLASS_INFO_ARRAY = [12, 0, 1, C.HEADER_SIZE] + [0] * 10 + [1, 2] + [0]


def test_long_class_infos_are_exported_in_full():
    name, value = "k" * (MAX_NAME_CHARS + 5), "v" * LONG
    md = _analyze_qt6(_qt6_image(["C", name, value], [_CLASS_INFO_ARRAY] * 4))
    assert len(md.classes) == 4 and len(md.classes[0].moc.class_infos[0].value) == LONG
    data = metadata_export(md)
    expected = {"name": name, "value": value, "name_index": 1, "value_index": 2, "clipped": False}
    assert [c["class_infos"] for c in data["classes"]] == [[expected]] * 4  # not clipped to 1 KiB
    [table] = data["string_tables"]
    assert table["strings"] == ["C", name, value]
    assert json.loads(json.dumps(data))["classes"][3]["class_infos"][0]["value"] == value


def test_class_infos_repeated_by_shared_records_are_bounded_and_kept_in_full():
    records = 24
    name, value = "k" * (MAX_NAME_CHARS + 5), "v" * LONG
    [cls] = _analyze_qt6(_qt6_image(["C", name, value], [_CLASS_INFO_ARRAY])).classes
    # records sharing one parse of one data array: the work budget was charged for one class info only
    shared = tuple(replace(cls, parsed=replace(cls.parsed, record=replace(cls.record, address=0x800000 + 56 * i)))
                   for i in range(records))
    md = QtMetadata(shared, 8, False)
    assert len({id(c.moc) for c in md.classes}) == 1 and len({c.address for c in md.classes}) == records
    data = metadata_export(md)
    infos = [info for c in data["classes"] for info in c["class_infos"]]
    assert len(infos) == records
    full = [info for info in infos if not info["clipped"]]
    clipped = [info for info in infos if info["clipped"]]
    assert full == infos[:len(full)]  # in full in class order, then clipped
    assert len(full) == report.MAX_EXPORT_INFO_CHARS // (len(name) + len(value)) == 15
    assert sum(len(info["name"]) + len(info["value"]) for info in full) <= report.MAX_EXPORT_INFO_CHARS
    assert all(info["value"] == value for info in full)
    assert all(info["value"] == "v" * MAX_NAME_CHARS + "..." for info in clipped)
    assert all(info["name"] == name for info in infos)  # short enough to fit in what the cap leaves
    [table] = data["string_tables"]
    assert all(table["strings"][info["value_index"]] == value and table["strings"][info["name_index"]] == name
               for info in infos)  # every clipped text is still in the export in full
    size = len(json.dumps(data))
    assert size <= report.MAX_EXPORT_INFO_CHARS + 2 * LONG + records * 4 * MAX_NAME_CHARS  # 24 MiB of values before


# --------------------------------------------------------------------------- emits of a long signal


def _long_signal_array() -> List[int]:
    """Class "C" (string 0) with signal ``s`` (string 1) taking 15 parameters of type string 2, unnamed (string
    3), and signal ``t`` (string 4) without parameters."""
    params = C.HEADER_SIZE + 12
    header = [12, 0, 0, 0, 2, C.HEADER_SIZE, 0, 0, 0, 0, 0, 0, 0, 2]
    methods = [1, 15, params, 3, C.METHOD_SIGNAL | PUBLIC, 0, 4, 0, params + 31, 3, C.METHOD_SIGNAL | PUBLIC, 0]
    return header + methods + [43] + [C.IS_UNRESOLVED_TYPE | 2] * 15 + [3] * 15 + [43] + [0]


def test_emit_notes_share_one_clipped_signature():
    md = _analyze_qt6(_qt6_image(["C", "s", "T" * LONG, "", "t"], [_long_signal_array()]))
    [cls] = md.classes
    assert len(cls.moc.methods[0].signature) > 15 * LONG  # a 15 MiB signature from 1 MiB of strings
    calls = [ActivateCall(0x5000, 0x5000 + 8 * i, cls.address, 0) for i in range(16)]
    calls.append(ActivateCall(0x5000, 0x5100, cls.address, 1))  # two signals: an emitting function, not a body
    bindings, notes = bind_signals(calls, md.by_address)
    assert bindings == [] and len(notes) == 17
    assert all(len(note.signature) <= MAX_TEXT_CHARS + 3 for note in notes)
    assert all(len(note.text) <= MAX_TEXT_CHARS + 3 for note in notes)
    assert len({id(note.signature) for note in notes if note.site != 0x5100}) == 1  # one string for 16 notes
    assert notes[0].text.startswith("emit C::s(" + "T" * 64)
    assert [n.signature for n in notes if n.site == 0x5100] == ["t()"]


# --------------------------------------------------------------------------- signature keys


def _reference_split(text: str) -> List[str]:
    """The per-character split at top-level commas (the oracle for the one-pass keying)."""
    parts, depth, current = [], 0, []
    for ch in text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


def _reference_type_key(name: str, depth: int = 0) -> str:
    """The level-by-level keying (each template level re-read): the oracle for the one-pass :func:`type_key`."""
    text = signatures._KEYWORDS.sub(" ", name).replace("&", " ")
    if "<" in text and depth < MAX_TEMPLATE_DEPTH:
        head, _, rest = text.partition("<")
        inner, _, tail = rest.rpartition(">")
        args = ",".join(_reference_type_key(arg, depth + 1) for arg in _reference_split(inner))
        text = f"{''.join(head.split())}<{args}>{''.join(tail.split())}"
    else:
        text = "".join(text.split())
    stars = len(text) - len(text.rstrip("*"))
    base = text.rstrip("*")
    base = signatures._CANONICAL.get(base, base)
    if base.startswith("QVector<"):
        base = "QList<" + base[len("QVector<"):]
    return base + "*" * stars


TYPE_TOKENS = ["A", "B", "QList", "QMap", "QVector", "QVariantMap", "QStringList", "qint64", "unsigned", "int", "long",
               "const", "struct", "class", "enum", "typename", "volatile", " ", "  ", "<", "<", ">", ">", ",", ",",
               "(", ")", "[", "]", "*", "&", "::", "x", "_", "Kconst", "constK", "\t"]


def _random_type(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return "".join(rng.choice(TYPE_TOKENS) for _ in range(rng.randrange(0, 60)))
    depth = rng.randrange(0, 40)
    leaves = [rng.choice(["int", "QString", "const QString &", "unsigned int", "A::B*", "x"]) for _ in range(3)]
    text = rng.choice(leaves)
    for _ in range(depth):
        text = f"{rng.choice(['QList', 'QMap', 'QVector', 'std::pair'])}<{text}{rng.choice(['', ', int', ' , x<y>'])}>"
        text += rng.choice(["", "*", " &", " const"])
    return text


def test_one_pass_type_keys_equal_the_level_by_level_keys():
    rng = random.Random(0x7E5)
    for _ in range(3000):
        name = _random_type(rng)
        assert len(name) <= signatures.MAX_KEYED_CHARS
        assert type_key(name) == _reference_type_key(name), name
        signature = f"f({name}, {_random_type(rng)})"
        cache: dict = {}
        assert signature_key(signature, cache) == signature_key(signature) == signature_key(signature, cache)
    for name in ("A<B,C>>D", "A>B<C", "A<<B>", "<,>", "A<B(,)C,[D,E]>", "A<B>,C<D>", "A<", ">A<B", "A<B>>>"):
        assert type_key(name) == _reference_type_key(name), name


class _ScanCounter:
    """Stands in for a compiled pattern and counts the characters its ``sub`` scans."""

    def __init__(self, pattern) -> None:
        self.pattern = pattern
        self.scanned = 0

    def sub(self, repl, text, *args, **kwargs):
        self.scanned += len(text)
        return self.pattern.sub(repl, text, *args, **kwargs)


def test_type_key_reads_a_nested_name_once(monkeypatch):
    counter = _ScanCounter(signatures._KEYWORDS)
    monkeypatch.setattr(signatures, "_KEYWORDS", counter)
    nested = "A<" * MAX_TEMPLATE_DEPTH + "x" * 3000 + ">" * MAX_TEMPLATE_DEPTH  # within the keyed length
    assert type_key(nested) == nested
    assert counter.scanned <= len(nested)  # each of the 32 levels re-read the rest of the name before
    counter.scanned = 0
    huge = "A<" * 40 + "x" * (LONG - 200) + ">" * 40
    assert type_key(huge) == huge and type_key(" a < b > " * 1000) == "a<b>" * 1000
    assert counter.scanned == 0  # longer than MAX_KEYED_CHARS: keyed as written, less whitespace


def test_method_index_keys_long_signatures_as_written(monkeypatch):
    nested = "A<" * 40 + "x" * ((1 << 16) - 200) + ">" * 40
    builder = ImageBuilder()
    builder.add_class(FClass("C", slots=[FMethod(f"s{i}", params=[(nested, "")]) for i in range(4)] +
                      [FMethod("plain", params=[("const QString &", "v")])]), 12)
    md = analyze_image(builder.image())
    keyed: List[int] = []
    original = signatures.type_key

    def counting(name: str) -> str:
        keyed.append(len(name))
        return original(name)

    monkeypatch.setattr(signatures, "type_key", counting)
    index = MethodIndex(md.classes)
    assert sum(keyed) <= 2 * MAX_TEXT_CHARS  # 256 KiB of nested type names were keyed level by level before
    [plain] = index.lookup("plain(QString)", "1")  # still normalized: matches "const QString &"
    assert plain.index == 4 and plain.signature == "plain(const QString &)"
    [first] = index.lookup(f"s0({nested})", "1")  # a long signature is still found as written
    assert first.index == 0


def test_method_index_build_can_be_cancelled():
    builder = ImageBuilder()
    builder.add_class(FClass("S", slots=[FMethod(f"s{i}") for i in range(600)]), 12)
    md = analyze_image(builder.image())
    polls: List[int] = []

    def cancelled() -> bool:
        polls.append(1)
        return len(polls) > 2

    with pytest.raises(AnalysisCancelled):
        MethodIndex(md.classes, should_cancel=cancelled)
    assert len(polls) == 3  # polled every 256 methods
    polls.clear()
    assert len(MethodIndex(md.classes, should_cancel=lambda: bool(polls.append(1))).by_key) == 600
    assert len(polls) == 3
