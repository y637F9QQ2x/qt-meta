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

import random
import struct

import pytest

from qt_meta.core import constants as C
from qt_meta.core.cgen import data_spans
from qt_meta.core.connect import AddressUse, MethodIndex, MethodRef, StringUse, pair_address_uses, pair_string_uses
from qt_meta.core.errors import LimitError, ParseError
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metacall import Abi, DispatchCase, bind_dispatch, method_prototype
from qt_meta.core.metaobject import Layout, parse_meta_object
from qt_meta.core.model import QtMetadata
from qt_meta.core import recover
from qt_meta.core.recover import analyze_image
from qt_meta.core.report import class_declaration, declarations_text, metadata_markdown
from qt_meta.core.signatures import MAX_TEMPLATE_DEPTH, parse_signal_slot, signature_key, type_key
from qt_meta.core.strings import read_qt5_strings, read_qt6_strings
from qt_meta.core.symbols import ITANIUM, MSVC, mangling_scheme, meta_class_from_symbol

from mocgen import FClass, FEnum, FMethod, FProperty, ImageBuilder, string_table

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
