from __future__ import annotations

from dataclasses import replace

import pytest

from qt_meta.core import constants as C
from qt_meta.core import metacall
from qt_meta.core.metacall import (Abi, ActivateCall, Binding, DispatchCase, bind_dispatch, bind_signals,
                                   enum_type_map, merge_bindings, method_prototype, static_metacall_prototype)
from qt_meta.core.model import MAX_NAME_CHARS, clip_name
from qt_meta.core.recover import analyze_image

from mocgen import FClass, FEnum, FMethod, FProperty, ImageBuilder, sample_class


def recovered(revision: int = 12):
    builder = ImageBuilder()
    cls = sample_class()
    cls.properties = list(cls.properties) + [
        FProperty("plain", "int", flags=C.PROP_READABLE | C.PROP_WRITABLE | C.PROP_RESETTABLE | C.PROP_DESIGNABLE |
                  C.PROP_SCRIPTABLE | C.PROP_STORED)]
    if revision >= 13:
        cls.enums = list(cls.enums) + [FEnum("Wides", [("High", 1 << 40)], enum_name="Wide", flag=True, wide=True)]
    builder.add_class(cls, revision)
    builder.add_class(FClass("fx::Worker", slots=[FMethod("run")]), revision)
    md = analyze_image(builder.image())
    return md, md.by_name["Counter"], md.by_name["fx::Worker"]


def test_bind_signals():
    md, counter, worker = recovered()
    classes = md.by_address
    calls = [ActivateCall(0x100, 0x110, counter.address, 0, 1),        # the body of valueChanged
             ActivateCall(0x200, 0x210, counter.address, 0, 3),        # emits two different signals: notes
             ActivateCall(0x200, 0x220, counter.address, 1, 3),
             ActivateCall(0x300, 0x310, counter.address, 2, 40),       # too big to be a signal body
             ActivateCall(0x400, 0x410, 0xDEAD, 0, 1),                 # not a recovered meta object
             ActivateCall(0x500, 0x510, counter.address, 7, 1),        # not a signal index
             ActivateCall(counter.static_metacall, 0x610, counter.address, 1, 1)]  # inlined into the metacall
    bindings, notes = bind_signals(calls, classes)
    assert [(b.address, b.name, b.role, b.confidence) for b in bindings] == [
        (0x100, "Counter::valueChanged", "signal", "high")]
    assert "activate" in bindings[0].evidence and bindings[0].method.index == 0
    assert [(n.function, n.site, n.text) for n in notes] == [
        (0x200, 0x210, "emit Counter::valueChanged(int)"), (0x200, 0x220, "emit Counter::labelChanged(QString)"),
        (0x300, 0x310, "emit Counter::changed()"), (counter.static_metacall, 0x610,
                                                     "emit Counter::labelChanged(QString)")]


def test_bind_dispatch():
    md, counter, worker = recovered()
    cases = [DispatchCase(0, 0, (0x1000,)), DispatchCase(0, 3, (0x1003, 0x2000)), DispatchCase(0, 99, (0x1099,)),
             DispatchCase(0, 4, ()), DispatchCase(0, 5, (counter.static_metacall,)),
             DispatchCase(C.call_value("CreateInstance", 12), 0, (0x3000,)),
             DispatchCase(1, 0, (0x4000,)), DispatchCase(2, 0, (0x4001,)), DispatchCase(2, 3, (0x4003,)),
             DispatchCase(3, 3, (0x4004,)), DispatchCase(9, 0, (0x5000,)), DispatchCase(None, 1, (0x6000,))]
    bindings = bind_dispatch(counter, cases)
    assert [(b.address, b.name, b.role) for b in bindings] == [
        (0x1000, "Counter::valueChanged", "signal"), (0x1003, "Counter::setValue", "slot"),
        (0x3000, "Counter::Counter", "constructor"), (0x4000, "Counter::value", "READ accessor"),
        (0x4001, "Counter::setValue", "WRITE accessor"), (0x4003, "Counter::plain_write", "WRITE accessor"),
        (0x4004, "Counter::plain_reset", "RESET function")]
    assert bindings[0].evidence == "qt_static_metacall InvokeMetaMethod case 0"
    assert "property int value" in bindings[3].describe() and "constructor Counter(QObject* parent)" in \
        bindings[2].describe()
    # without properties or constructors, an unknown call is the method switch
    assert [(b.name, b.evidence) for b in bind_dispatch(worker, [DispatchCase(None, 0, (0x7000,))])] == [
        ("fx::Worker::run", "qt_static_metacall InvokeMetaMethod (assumed) case 0")]
    qt5_md, qt5_counter, _w = recovered(8)
    create = C.call_value("CreateInstance", 8)
    assert create == 9
    assert [b.role for b in bind_dispatch(qt5_counter, [DispatchCase(create, 1, (0x1,))])] == ["constructor"]


def test_merge_bindings():
    md, counter, worker = recovered()
    methods = counter.moc.methods
    add, add_clone = methods[6], methods[7]
    medium = Binding(0x10, "Counter", "method", "add", "medium", "case 7", add_clone)
    full = Binding(0x10, "Counter", "method", "add", "medium", "case 6", add)
    high = Binding(0x20, "Counter", "signal", "valueChanged", "high", "activate", methods[0])
    wrong = Binding(0x20, "Counter", "slot", "setValue", "medium", "case 3", methods[3])
    other = Binding(0x30, "Counter", "WRITE accessor", "setValue", "medium", "case", None, counter.moc.properties[0])
    chosen, conflicts, total = merge_bindings([medium, full, high, wrong, other])
    assert chosen[0x10] is full and chosen[0x20] is high and chosen[0x30] is other
    assert total == 1
    assert conflicts == ["0x20 is claimed as Counter::valueChanged and as Counter::setValue; kept Counter::valueChanged"]
    assert other.describe().startswith("Counter: WRITE accessor of property int value")
    assert Binding(1, "A", "qt_metacall", "qt_metacall", "high", "call").describe() == "A: qt_metacall (call)"


def test_merge_bindings_caps_and_clips_conflicts():
    # classes that share one qt_static_metacall claim each of its functions once per class, and a string table
    # may give their names up to 1 MiB: the conflicts are capped and clipped, the choice of each function is not
    limit = MAX_NAME_CHARS
    count = metacall.MAX_CONFLICTS + 44
    bindings, best, names = [], {}, {}
    for i in range(count):
        address = 0x1000 + 0x10 * i
        weak = Binding(address, f"Weak{i}_" + "w" * (limit + 100), "slot", f"lose{i}_" + "l" * (limit + 50),
                       "medium", f"case {i}")
        strong = Binding(address, f"Strong{i}_" + "s" * (limit + 200), "signal", f"keep{i}_" + "k" * (limit + 75),
                         "high", "activate")
        # the best claim comes second for even addresses and first for odd ones, on both sides of the cap
        bindings.extend([weak, strong] if i % 2 == 0 else [strong, weak])
        best[address] = strong
        names[address] = [f"{clip_name(b.class_name)}::{clip_name(b.member)}" for b in (weak, strong)]
    chosen, conflicts, total = merge_bindings(bindings)
    assert len(conflicts) == metacall.MAX_CONFLICTS
    assert total == count  # the conflicts past the cap are counted, not dropped silently
    assert len(chosen) == count
    assert all(chosen[address] is strong for address, strong in best.items())
    past_cap = [address for i, address in enumerate(best) if i >= metacall.MAX_CONFLICTS]
    assert len(past_cap) == 44 and all(chosen[address].confidence == "high" for address in past_cap)
    bound = 3 * (2 * limit + 8) + 64
    for i, text in enumerate(conflicts):
        address = 0x1000 + 0x10 * i
        weak, strong = names[address]
        # both names of each claim are longer than the limit, so each is cut and marked
        assert weak.count("...") == 2 and strong.count("...") == 2
        first, second = (weak, strong) if i % 2 == 0 else (strong, weak)
        assert text == f"{address:#x} is claimed as {first} and as {second}; kept {strong}"
        assert len(text) <= bound


def test_prototypes():
    md, counter, worker = recovered(13)
    moc = counter.moc
    sysv = Abi(ptrsize=8)
    msvc32 = Abi(ptrsize=4, msvc=True, thiscall=True, long_size=4)
    enums = enum_type_map(md.classes)
    assert method_prototype(counter, moc.methods[3], sysv) == "void f(struct Counter* this, int32_t value)"
    assert method_prototype(counter, moc.methods[3], msvc32) == "void __thiscall f(struct Counter* this, int32_t value)"
    # QString parameters are always passed through a pointer
    assert method_prototype(counter, moc.methods[1], sysv) == "void f(struct Counter* this, void* label)"
    assert method_prototype(counter, moc.methods[6], sysv) == "int32_t f(struct Counter* this, int32_t a, int32_t b)"
    tagged = moc.methods[8]  # Counter* tagged(fx::Channel): fx::Channel is not known as an enum here
    assert method_prototype(counter, tagged, sysv) is None
    assert method_prototype(counter, tagged, sysv, {"fx::Channel": "int32_t"}) == \
        "struct Counter* f(struct Counter* this, int32_t channel)"
    assert method_prototype(counter, moc.constructors[0], sysv) == "void f(struct Counter* this, struct QObject* parent)"
    assert method_prototype(counter, moc.constructors[0], Abi(msvc=True)) == \
        "struct Counter* f(struct Counter* this, struct QObject* parent)"
    assert enums["Counter::Mode"] == "int32_t" and enums["Counter::Wide"] == "int64_t"
    assert static_metacall_prototype().startswith("void f(struct QObject* _o, enum QMetaObjectCall _c")


@pytest.mark.parametrize("ret, params, expected", [
    ("QString", [], "void* f(void* result, struct C* this)"),
    ("long", [("ulong", "u")], "int64_t f(struct C* this, uint64_t u)"),
    ("void", [("const char*", "s"), ("void**", "pp"), ("QList<int>", "l")],
     "void f(struct C* this, char* s, void** pp, void* l)"),
    ("Mode", [("Mode", "this")], "int32_t f(struct C* this, int32_t arg1)"),
    ("void", [("QSize", "size")], None),
    ("QPoint", [], None),
    ("void", [("int", "1st")], "void f(struct C* this, int32_t arg1)"),
    ("void", [("Foo<int>*", "p")], "void f(struct C* this, void* p)"),
])
def test_prototype_rules(ret, params, expected):
    builder = ImageBuilder()
    builder.add_class(FClass("C", methods=[FMethod("m", ret, params)], enums=[FEnum("Mode", [("A", 0)])]), 12)
    cls = analyze_image(builder.image()).classes[0]
    assert method_prototype(cls, cls.moc.methods[0], Abi()) == expected


def test_msvc_class_return():
    builder = ImageBuilder()
    builder.add_class(FClass("C", methods=[FMethod("name", "QString", [("int", "i")])]), 12)
    cls = analyze_image(builder.image()).classes[0]
    assert method_prototype(cls, cls.moc.methods[0], Abi(msvc=True, long_size=4)) == \
        "void* f(struct C* this, void* result, int32_t i)"
    assert method_prototype(cls, cls.moc.methods[0], Abi(ptrsize=4, long_size=4)) == \
        "void* f(void* result, struct C* this, int32_t i)"


# --------------------------------------------------------------------------- enum and flag types


def _holder(revision: int = 12, enums=None, **members):
    builder = ImageBuilder()
    enums = enums if enums is not None else [FEnum("Options", [("A", 1), ("B", 2)], enum_name="Option", flag=True),
                                             FEnum("Mode", [("Off", 0)])]
    builder.add_class(FClass("Holder", enums=enums, **members), revision)
    builder.add_class(FClass("User", slots=[FMethod("take", params=[("Holder::Options", "o")]),
                                            FMethod("pick", params=[("Holder::Option", "o")])]), revision)
    md = analyze_image(builder.image())
    return md, md.by_name["Holder"], md.by_name["User"]


@pytest.mark.parametrize("abi", [Abi(ptrsize=8, msvc=True, long_size=4), Abi(), Abi(ptrsize=4, msvc=True,
                                                                                     thiscall=True, long_size=4)])
def test_flag_types_leave_the_method_untyped(abi):
    md, holder, user = _holder(methods=[FMethod("options", "Options"), FMethod("option", "Option"),
                                        FMethod("mode", "Mode")],
                               slots=[FMethod("setOptions", params=[("Options", "o")]),
                                      FMethod("setOption", params=[("Option", "o")])])
    enums = enum_type_map(md.classes)
    by_name = {m.name: m for m in holder.moc.methods}
    # QFlags<Option> is a class: MSVC returns it through a hidden pointer and moc writes "const Options &" as
    # "Options", so a prototype would be a guess
    assert method_prototype(holder, by_name["options"], abi, enums) is None
    assert method_prototype(holder, by_name["setOptions"], abi, enums) is None
    this = "struct Holder* this"
    convention = "__thiscall " if abi.thiscall else ""
    assert method_prototype(holder, by_name["option"], abi, enums) == f"int32_t {convention}f({this})"
    assert method_prototype(holder, by_name["mode"], abi, enums) == f"int32_t {convention}f({this})"
    assert method_prototype(holder, by_name["setOption"], abi, enums) == f"void {convention}f({this}, int32_t o)"
    take, pick = user.moc.methods
    assert method_prototype(user, take, abi, enums) is None
    assert method_prototype(user, pick, abi, enums) == f"void {convention}f(struct User* this, int32_t o)"
    assert enums["Holder::Options"] is None and enums["Holder::Option"] == "int32_t"
    assert enums["Holder::Mode"] == "int32_t"


def test_flags_of_revision_7_are_left_untyped():
    # revision 7 does not record a flag's enum: a flag type cannot be told from an enum declared as a flag
    md, holder, user = _holder(7, enums=[FEnum("Options", [("A", 1)], flag=True), FEnum("Mode", [("Off", 0)])],
                               methods=[FMethod("options", "Options"), FMethod("mode", "Mode")])
    enums = enum_type_map(md.classes)
    options, mode = holder.moc.methods
    assert method_prototype(holder, options, Abi(), enums) is None
    assert method_prototype(holder, mode, Abi(), enums) == "int32_t f(struct Holder* this)"
    assert metacall.class_enum_types(holder) == {"Options": None, "Mode": "int32_t"}


def test_an_enum_name_shared_with_a_flag_type_of_another_class_stays_untyped():
    builder = ImageBuilder()
    builder.add_class(FClass("Twin", enums=[FEnum("Kinds", [("A", 1)], enum_name="Kind", flag=True)]), 12)
    builder.add_class(FClass("Twin", enums=[FEnum("Kinds", [("A", 1)])], slots=[FMethod("s")]), 12)
    enums = enum_type_map(analyze_image(builder.image()).classes)
    assert enums["Twin::Kinds"] is None and enums["Twin::Kind"] == "int32_t"


class _CountingEnums(tuple):
    """The enumerators of a class, counting the passes over them."""

    passes = 0

    def __iter__(self):
        type(self).passes += 1
        return super().__iter__()


def test_prototypes_look_enums_up_once_per_class():
    count = 2000
    enums = [FEnum(f"E{i}", [(f"K{i}", i)]) for i in range(count)]
    params = [(f"E{count - 1}", f"a{i}") for i in range(128)]
    md, holder, _user = _holder(enums=enums, signals=[FMethod("wide", params=params)])
    assert len(holder.moc.enumerators) == count
    counted = _CountingEnums(holder.moc.enumerators)
    _CountingEnums.passes = 0
    cls = replace(holder, parsed=replace(holder.parsed, moc=replace(holder.moc, enumerators=counted)))
    expected = "void f(struct Holder* this, " + ", ".join(f"int32_t a{i}" for i in range(128)) + ")"
    assert method_prototype(cls, cls.moc.methods[0], Abi()) == expected
    assert _CountingEnums.passes == 1  # one pass builds the lookup; each of 128 parameters scanned 2000 enums before
    local = metacall.class_enum_types(cls)
    _CountingEnums.passes = 0
    for _ in range(50):
        assert method_prototype(cls, cls.moc.methods[0], Abi(), {}, local) == expected
    assert _CountingEnums.passes == 0  # a caller typing many methods of one class passes the lookup
    assert local[f"E{count - 1}"] == "int32_t" and len(local) == count
