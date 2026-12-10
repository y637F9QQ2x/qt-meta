from __future__ import annotations

import struct

import pytest

from qt_meta.core import constants as C
from qt_meta.core.errors import LimitError, ParseError
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.moc import MocData, parse_moc_data, read_header
from qt_meta.core.strings import read_strings

from mocgen import FClass, FEnum, FMethod, FProperty, MocWriter, sample_class, string_table

STRINGS = 0x10000
DATA = 0x20000


def build(revision: int, cls: FClass = None):
    cls = cls or sample_class()
    if revision >= 13 and cls is not None:
        cls.enums = list(cls.enums) + [FEnum("Wides", [("Low", 1), ("High", 1 << 40)], enum_name="Wide", flag=True,
                                             scoped=True, wide=True)]
    strings, words = MocWriter(revision).build(cls)
    return strings, words


def image(strings, words, revision, *, pad=64):
    blob = string_table(strings, revision <= 8, 8, False)
    data = struct.pack(f"<{len(words)}I", *words) + b"\0" * pad
    return MemoryImage([Region(STRINGS, blob), Region(DATA, data)], ptrsize=8)


def parse(strings, words, revision, **kwargs) -> MocData:
    img = image(strings, words, revision)
    table = read_strings(img, STRINGS, "qt5" if revision <= 8 else "qt6")
    return parse_moc_data(img, DATA, table, **kwargs)


@pytest.mark.parametrize("revision", range(7, 14))
def test_every_revision_decodes_the_sample_class(revision):
    strings, words = build(revision)
    moc = parse(strings, words, revision)
    assert moc.revision == revision and moc.class_name == "Counter" and moc.length == len(words)
    assert moc.header == tuple(words[:14]) and moc.size == 4 * len(words)
    assert [m.signature for m in moc.signals] == ["valueChanged(int)", "labelChanged(QString)", "changed()"]
    assert [(m.signature, m.access) for m in moc.slots] == [("setValue(int)", "public"), ("setLabel(QString)",
                                                                                       "protected"),
                                                            ("reset()", "private")]
    assert moc.slots[2].tag == "Q_NOREPLY"
    assert [m.signature for m in moc.invokables] == ["add(int,int)", "add(int)", "tagged(fx::Channel)"]
    add, add_clone, tagged = moc.invokables
    assert add.return_name == "int" and add.is_const == (revision >= 10) and add_clone.cloned and not add.cloned
    assert tagged.revisioned and tagged.revision == 3 and tagged.return_name == "Counter*"
    assert [a.type.name for a in tagged.arguments] == ["fx::Channel"] and not tagged.arguments[0].type.builtin
    assert moc.signals[0].arguments[0].type.builtin and moc.signals[0].return_type.is_void
    assert [len(c.arguments) for c in moc.constructors] == [1, 0]
    assert all(c.kind == "constructor" and c.return_type is None for c in moc.constructors)
    assert moc.constructors[1].cloned
    value, label, mode = moc.properties
    assert (value.name, value.type.name, value.notify, value.notify_name) == ("value", "int", 0, None)
    assert (label.notify, label.notify_name, label.revision) == (None, "objectNameChanged", 2)
    assert mode.notify is None and mode.has(C.PROP_ENUM_OR_FLAG) and not mode.has(C.PROP_WRITABLE)
    enums = {e.name: e for e in moc.enumerators}
    assert [(k.name, enums["Mode"].signed_value(k)) for k in enums["Mode"].keys] == [("Off", 0), ("On", 1),
                                                                                   ("Broken", -1)]
    options = enums["Options"]
    assert options.is_flag and options.enum_name == ("Option" if revision >= 8 else "Options")
    assert options.signed_value(options.keys[2]) == 2
    if revision >= 13:
        wide = enums["Wides"]
        assert wide.is_64bit and wide.keys[1].value == 1 << 40 and wide.signed_value(wide.keys[1]) == 1 << 40
    assert [(i.name, i.value) for i in moc.class_infos] == [("Author", 'test "suite"')]
    assert moc.method(0).name == "valueChanged" and moc.method(99) is None and moc.method(-1) is None
    assert moc.method_entry_size == (5 if revision < 9 else 6)
    assert moc.property_entry_size == (3 if revision < 9 else 5)
    assert moc.enum_entry_size == (4 if revision < 8 else 5)
    assert (moc.methods[0].metatype_offset is None) == (revision < 9)
    assert read_header(image(strings, words, revision), DATA) == tuple(words[:14])


def test_method_text():
    strings, words = build(12)
    moc = parse(strings, words, 12)
    assert moc.signals[0].declaration("Counter") == "void valueChanged(int newValue)"
    assert moc.invokables[0].declaration() == "int add(int a, int b) const"
    assert moc.constructors[0].declaration("fx::Counter") == "Counter(QObject* parent)"
    assert moc.constructors[1].declaration() == "Counter()"
    assert moc.slots[2].access == "private" and not moc.slots[2].scriptable and not moc.slots[2].compatibility
    flags = FMethod("f", scriptable=True, compat=True)
    moc2 = parse(*build(12, FClass("X", methods=[flags])), 12)
    assert moc2.methods[0].scriptable and moc2.methods[0].compatibility


def test_minimal_class():
    strings, words = MocWriter(10).build(FClass("Empty"))
    moc = parse(strings, words, 10)
    assert moc.length == 15 and not moc.methods and not moc.properties and not moc.enumerators


def test_revision_limits():
    strings, words = build(13)
    words[0] = 6
    with pytest.raises(ParseError, match="older"):
        parse(strings, words, 13)
    words[0] = 14
    with pytest.raises(ParseError, match="newer"):
        parse(strings, words, 13)
    moc = parse(strings, words, 13, allow_newer=True)
    assert moc.revision == 14 and any("newer" in w for w in moc.warnings)


def mutate(revision: int, index: int, value: int, cls: FClass = None):
    strings, words = build(revision, cls)
    words[index] = value
    return strings, words


def test_header_errors():
    with pytest.raises(ParseError, match="meta-object flags"):
        parse(*mutate(12, 12, 0x10), 12)
    assert parse(*mutate(12, 12, 0x10), 12, strict=False).flags == 0x10
    with pytest.raises(ParseError, match="signals but only"):
        parse(*mutate(12, 13, 99), 12)
    with pytest.raises(ParseError, match="empty constructor table"):
        parse(*mutate(12, 11, 7, FClass("X")), 12)
    assert parse(*mutate(12, 11, 7, FClass("X")), 12, strict=False).constructors == ()
    with pytest.raises(ParseError, match="overlaps the header"):
        parse(*mutate(12, 5, 3), 12)
    with pytest.raises(ParseError, match="past the mapped array"):
        parse(*mutate(12, 5, 70000), 12)
    with pytest.raises(LimitError):
        parse(*mutate(12, 4, 1 << 17), 12)
    with pytest.raises(ParseError, match="outside the table"):
        parse(*mutate(12, 1, 999), 12)


def test_method_errors():
    strings, words = build(12)
    first = words[5]
    flags_at = first + 4
    with pytest.raises(ParseError, match="method table holds a constructor"):
        parse(*mutate(12, flags_at, C.METHOD_CONSTRUCTOR | 2), 12)
    with pytest.raises(ParseError, match="unknown method flags"):
        parse(*mutate(12, flags_at, words[flags_at] | 0x200), 12)
    with pytest.raises(ParseError, match="unknown method flags"):
        parse(*mutate(9, build(9)[1][5] + 4, build(9)[1][build(9)[1][5] + 4] | 0x100), 9)
    with pytest.raises(LimitError):
        parse(*mutate(12, first + 1, 200), 12)
    with pytest.raises(ParseError, match="overlaps the header"):
        parse(*mutate(12, first + 2, 3), 12)
    ctor_flags = words[11] + 4
    with pytest.raises(ParseError, match="non-constructor"):
        parse(*mutate(12, ctor_flags, 2), 12)
    with pytest.raises(ParseError, match="signals are not the first"):
        parse(*mutate(12, flags_at, C.METHOD_SLOT | 2), 12)
    moc = parse(*mutate(12, flags_at, C.METHOD_SLOT | 2), 12, strict=False)
    assert any("signal order" in w for w in moc.warnings)


def test_type_errors():
    strings, words = build(12)
    params = words[words[5] + 2]
    with pytest.raises(ParseError, match="neither built in"):
        parse(*mutate(12, params, 0x12345), 12)
    moc = parse(*mutate(12, params, 0x12345), 12, strict=False)
    assert moc.methods[0].return_name == "QMetaType(0x12345)"
    with pytest.raises(ParseError, match="outside the table"):
        parse(*mutate(12, params, C.IS_UNRESOLVED_TYPE | 999), 12)


def test_property_errors():
    strings, words = build(12)
    prop = words[7]
    with pytest.raises(ParseError, match="unknown property flags"):
        parse(*mutate(12, prop + 2, C.PROP_NOTIFY), 12)
    with pytest.raises(ParseError, match="is not a signal"):
        parse(*mutate(12, prop + 3, 50), 12)
    assert parse(*mutate(12, prop + 3, 50), 12, strict=False).properties[0].notify is None
    strings5, words5 = build(8)
    with pytest.raises(ParseError, match="unknown property flags"):
        parse(*mutate(8, words5[7] + 2, 0x80000000), 8)


def test_qt5_property_arrays():
    cls = FClass("P", signals=[FMethod("changed")],
                 properties=[FProperty("a", "int", notify="changed", revision=4), FProperty("b", "bool")])
    moc = parse(*build(8, cls), 8)
    assert [(p.notify, p.revision) for p in moc.properties] == [(0, 4), (None, 0)]
    assert moc.properties[0].has(C.PROP_NOTIFY) and moc.properties[0].has(C.PROP_REVISIONED)


def test_enum_errors():
    strings, words = build(13)
    enum = words[9]
    with pytest.raises(ParseError, match="unknown enum flags"):
        parse(*mutate(13, enum + 2, 0x80), 13)
    with pytest.raises(ParseError, match="unknown enum flags"):
        parse(*mutate(12, build(12)[1][9] + 2, C.ENUM_IS_64BIT), 12)
    with pytest.raises(LimitError):
        parse(*mutate(13, enum + 3, 1 << 17), 13)
    with pytest.raises(ParseError, match="overlaps the header"):
        parse(*mutate(13, enum + 4, 2), 13)


def test_end_marker():
    strings, words = build(12)
    words[-1] = 7
    with pytest.raises(ParseError, match="end-of-data"):
        parse(strings, words, 12)
    img = image(strings, words, 12, pad=0)
    moc = parse_moc_data(img, DATA, read_strings(img, STRINGS, "qt6"), strict=False)
    assert moc.length == len(words) - 1 and any("end-of-data" in w for w in moc.warnings)


def test_unaligned_and_unmapped():
    strings, words = build(12)
    img = image(strings, words, 12)
    table = read_strings(img, STRINGS, "qt6")
    with pytest.raises(ParseError, match="aligned"):
        parse_moc_data(img, DATA + 2, table)
    with pytest.raises(ParseError):
        parse_moc_data(img, 0x90000, table)
