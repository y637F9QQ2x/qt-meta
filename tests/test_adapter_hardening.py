"""bn_adapter: the C++ ABI from the symbols, operator new in constructor cases, exact connect pairing, and
symbol names and stored state that are not what the plugin wrote."""

from __future__ import annotations

import binaryninja as bn
import pytest

from qt_meta import bn_adapter as adapter
from qt_meta import plugin
from qt_meta.core import constants as C
from qt_meta.core.connect import MethodIndex, pair_string_uses
from qt_meta.core.metacall import Binding, DispatchCase, bind_dispatch, method_prototype
from qt_meta.core.model import MAX_NAME_CHARS, MAX_TEXT_CHARS
from qt_meta.core.recover import analyze_image
from qt_meta.core.symbols import Symbol, SymbolTable

from bnviews import (Op, block, call, const, const_ptr, eq, if_, metacall_function, node, switch, synthetic_view, var,
                     view_from_fixture, view_from_image)
from mocgen import FClass, FMethod, FProperty, ImageBuilder
from qtfixtures import load


@pytest.mark.parametrize("name", ["qt5152-pe-x86_64", "qt624-pe-i686", "qt693-pe-x86_64"])
def test_mingw_builds_use_the_itanium_abi(name):
    view = view_from_fixture(load(name))
    inputs = adapter.view_inputs(view)
    abi = adapter.view_abi(view, inputs.symbols)
    assert not abi.msvc and adapter.is_windows(view) and abi.long_size == 4
    assert abi.thiscall == (name == "qt624-pe-i686")
    assert adapter.view_abi(view).msvc  # without symbols a Windows binary is taken for MSVC


def test_msvc_and_other_abis_from_symbols():
    view = view_from_fixture(load("qt693-pe-x86_64"))
    msvc = SymbolTable([Symbol(0x10, "__imp_?staticMetaObject@QObject@@2UQMetaObject@@B", "import-slot")])
    assert adapter.view_abi(view, msvc).msvc
    assert adapter.view_abi(view, SymbolTable()).msvc
    elf = view_from_fixture(load("qt683-elf-aarch64"))
    abi = adapter.view_abi(elf, adapter.view_inputs(elf).symbols)
    assert not abi.msvc and abi.indirect_result_register and abi.long_size == 8
    assert not adapter.view_abi(view_from_fixture(load("qt693-elf-x86_64"))).indirect_result_register


def test_mingw_prototypes_put_the_result_pointer_first():
    view = view_from_fixture(load("qt693-pe-x86_64"))
    inputs, md = _analyzed(view)
    counter = md.find("Counter")
    describe = next(m for m in counter.moc.methods if m.name == "describe")  # QString describe() const
    abi = adapter.view_abi(view, inputs.symbols)
    assert method_prototype(counter, describe, abi) == "void* f(void* result, struct Counter* this)"
    ctor = counter.moc.constructors[0]
    assert method_prototype(counter, ctor, abi) == "void f(struct Counter* this, struct QObject* parent)"


def _analyzed(view):
    inputs = adapter.view_inputs(view)
    return inputs, analyze_image(inputs.image, symbols=inputs.symbols, scan_ranges=inputs.scan_ranges,
                                 options=inputs.options, arch=inputs.arch)


def test_operator_new_is_not_taken_for_the_constructor():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    create = C.call_value("CreateInstance", 12)
    construct = C.call_value("ConstructInPlace", 12)
    operator_new = code[6]  # a local operator new, as MSVC and static builds link it
    func.hlil_root = block(
        if_(eq(var(c), const(create)),
            switch(var(ident), [
                ([0], block(node(Op.HLIL_VAR_INIT, dest=None, src=call(operator_new, const(0x18))),
                            call(code[1], var(o), var(a)))),
                ([1], block(call(operator_new, const(0x18), const(16)), call(code[2], var(o))))])),
        if_(eq(var(c), const(construct)),
            switch(var(ident), [([0], call(code[1], var(a), var(a)))])),
        if_(eq(var(c), const(0)), switch(var(ident), [([2], call(code[3]))])))  # no parameters seen: kept
    cases = adapter.dispatch_cases(func, adapter.is_internal_function(view))
    assert cases == [DispatchCase(create, 0, (code[1],)), DispatchCase(create, 1, (code[2],)),
                     DispatchCase(construct, 0, (code[1],)), DispatchCase(0, 2, (code[3],))]
    md = _analyzed(view)[1]
    roles = {(b.address, b.role) for b in bind_dispatch(md.find("Counter"), cases)}
    assert (code[1], "constructor") in roles and (code[2], "constructor") in roles
    assert all(address != operator_new for address, _role in roles)


def _connect(target, sender, signal, receiver, slot, address):
    return node(Op.HLIL_CALL, address, dest=const_ptr(target),
                params=[var(sender), const_ptr(signal), var(receiver), const_ptr(slot), const(0)])


def test_string_uses_carry_the_call_and_argument():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    connect = code[7]
    func, params = metacall_function(view, code[0])
    o = params[0]
    # push order (32-bit x86): each slot string is referenced before its signal string
    for site, string in ((code[0] + 0x04, slot_string), (code[0] + 0x0A, signal_string),
                         (code[0] + 0x24, slot_string), (code[0] + 0x2A, signal_string)):
        view.add_code_ref(site, string, code[0])
    func.hlil_root = block(_connect(connect, o, signal_string, o, slot_string, code[0] + 0x10),
                           _connect(connect, o, signal_string, o, slot_string, code[0] + 0x30))
    _strings, uses = adapter.string_uses(view, adapter.image_from_view(view))
    assert sorted((u.site, u.call, u.argument, u.string.code) for u in uses) == [
        (code[0] + 0x04, code[0] + 0x10, 3, "1"), (code[0] + 0x0A, code[0] + 0x10, 1, "2"),
        (code[0] + 0x24, code[0] + 0x30, 3, "1"), (code[0] + 0x2A, code[0] + 0x30, 1, "2")]
    md = _analyzed(view)[1]
    edges, unpaired = pair_string_uses(uses, MethodIndex(md.classes))  # any argument order hint is irrelevant
    assert [(e.signal.label, e.slot.label, e.site) for e in edges] == [
        ("Counter::valueChanged(int)", "Display::show(int)", code[0] + 0x0A),
        ("Counter::valueChanged(int)", "Display::show(int)", code[0] + 0x2A)] and not unpaired


def test_string_uses_without_il_fall_back_to_positions():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    with_il, params = metacall_function(view, code[0])
    view.add_code_ref(code[0] + 4, signal_string, code[0])
    view.add_code_ref(code[0] + 12, slot_string, code[0])
    view.add_code_ref(code[0] + 40, slot_string, code[0])  # stored in a variable first: no call takes it
    with_il.hlil_root = block(_connect(code[7], params[0], signal_string, params[0], 0x1234, code[0] + 0x20))
    broken = view.add_fake_function(code[1])
    broken.hlil_error = RuntimeError("analysis skipped this function")
    view.add_code_ref(code[1] + 4, slot_string, code[1])
    view.add_code_ref(code[1] + 10, signal_string, code[1])
    _strings, uses = adapter.string_uses(view, adapter.image_from_view(view))
    found = sorted((u.function, u.site, u.call, u.argument) for u in uses)
    assert found == [(code[0], code[0] + 4, code[0] + 0x20, 1), (code[0], code[0] + 12, None, None),
                     (code[0], code[0] + 40, None, None), (code[1], code[1] + 4, None, None),
                     (code[1], code[1] + 10, None, None)]
    md = _analyzed(view)[1]
    edges, unpaired = pair_string_uses(uses, MethodIndex(md.classes), sender_first=False)
    # the function without IL is paired by position (right to left); the call with one string is not
    assert [(e.function, e.site) for e in edges] == [(code[1], code[1] + 10)]
    assert len(unpaired) == 3


def test_string_arguments_walk_only_what_is_needed():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    accessed = []

    class Counting(bn.Function):
        @property
        def hlil(self):
            accessed.append(self.start)
            return super().hlil

    for start in code[:3]:
        view._functions[start] = Counting(view, start)
    view.add_code_ref(code[0] + 4, slot_string, code[0])                     # a lone SLOT(): nothing to pair
    view.add_code_ref(code[1] + 4, slot_string, code[1])                     # two SLOT()s, no SIGNAL()
    view.add_code_ref(code[1] + 8, slot_string, code[1])
    view.add_code_ref(code[2] + 4, signal_string, code[2])                   # a connect
    view.add_code_ref(code[2] + 8, slot_string, code[2])
    visited = []

    class Spy(bn.FakeHLILInstruction):
        @property
        def operation(self):
            visited.append(self.address)
            return super().operation

    spy = Spy(Op.HLIL_NOP, [], code[2] + 0x30)
    view._functions[code[2]].hlil_root = block(
        _connect(code[7], None, signal_string, None, slot_string, code[2] + 0x10), spy)
    _strings, uses = adapter.string_uses(view, adapter.image_from_view(view))
    assert accessed == [code[2]]
    assert code[2] + 0x30 not in visited  # both references were found before the walk reached it
    assert sorted((u.site, u.argument) for u in uses if u.function == code[2]) == [(code[2] + 4, 1), (code[2] + 8, 3)]


def test_nearest_reference_choice():
    found = [(0x10, 1), (0x20, 2), (0x30, 1), (0x50, 1)]
    taken = set()
    assert adapter._nearest_reference(found, taken, 1, 0x40) == 2      # the closest before the call
    assert adapter._nearest_reference(found, taken, 1, 0x40) == 0      # then the next closest before
    assert adapter._nearest_reference(found, taken, 1, 0x40) == 3      # then the first after
    assert adapter._nearest_reference(found, taken, 1, 0x40) is None
    assert adapter._nearest_reference(found, set(), 3, 0x40) is None


def test_call_parameters_of_odd_instructions():
    class Odd:
        operation = Op.HLIL_CALL

        @property
        def params(self):
            raise RuntimeError("the core cannot describe this call")

    assert adapter._call_params(Odd()) == [] and not adapter._constant_arguments(Odd())
    assert adapter._constant_arguments(call(0x10, const(8), node(Op.HLIL_ZX, src=const(1))))
    assert not adapter._constant_arguments(call(0x10)) and not adapter._constant_arguments(call(0x10, var(None)))


# --------------------------------------------------------------------------- symbol names


def test_view_symbols_with_non_ascii_digits():
    view = bn.BinaryView(b"")
    for address, name in ((0x10, "_ZN²staticMetaObject"), (0x20, "_ZN1²QObject16staticMetaObjectE"),
                          (0x30, "?staticMetaObject@²@@2UQMetaObject@@B"),
                          (0x40, "_ZN7QObject16staticMetaObjectE")):
        view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.DataSymbol, address, name))
    table, activate = adapter.view_symbols(view)  # used to raise ValueError, failing every command
    addresses = {s.address for s in table}
    assert 0x40 in addresses and not addresses & {0x10, 0x20} and activate == []


# --------------------------------------------------------------------------- stored state


CORRUPT_STATES = [5, 1.5, "QMetaObject", [1], {"types_defined": 5}, {"types_defined": "QMetaObjectX"},
                  {"meta_objects": [1, [2], ["a", "b"], [3, "C", 4]]}, {"revisions": [[1]]},
                  {"version": 99, "types_defined": ["QMetaObject"]}, {"version": True, "classes": "x"},
                  {"layouts": [True, 3], "externals": {"a": 1}, "helper_types": [1.5, 2]}]


def _label(view, md, **kwargs):
    return adapter.apply_metadata(view, md, plugin.Options().apply_options("label"), **kwargs)


def _assert_clean_state(stored):
    assert stored["version"] == adapter.STATE_VERSION and isinstance(stored["classes"], int)
    for key in ("types_defined", "helper_types", "layouts", "externals"):
        assert all(isinstance(item, str) for item in stored[key]), key
    assert all(isinstance(r, int) and not isinstance(r, bool) for r in stored["revisions"])
    assert all(isinstance(a, int) and isinstance(n, str) for a, n in stored["meta_objects"])


@pytest.mark.parametrize("merge", [False, True])
@pytest.mark.parametrize("key", [adapter.LEGACY_KEY, adapter.STATE_KEY])
@pytest.mark.parametrize("value", CORRUPT_STATES, ids=repr)
def test_corrupt_stored_state_is_tolerated(value, key, merge):
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = _analyzed(view)
    view.store_metadata(key, value)
    summary = _label(view, md, merge_stored=merge)
    assert summary.errors == 0 and not summary.cancelled
    stored = view.query_metadata(adapter.STATE_KEY)
    _assert_clean_state(stored)
    assert stored["types_defined"] == ["QMetaObject"] and stored["classes"] == len(md.classes)
    assert {"QMetaObject", "QtMocHeader"} <= set(stored["helper_types"])
    assert adapter.view_state_found(view)


@pytest.mark.parametrize("key", [adapter.LEGACY_KEY, adapter.STATE_KEY])
def test_a_substring_never_claims_a_foreign_type(key):
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = _analyzed(view)
    foreign = bn.Type("struct", 8, "struct QMetaObject")
    view.define_user_type("QMetaObject", foreign)
    view.store_metadata(key, {"types_defined": "QMetaObjectX"})  # "QMetaObject" in "QMetaObjectX" is true
    assert _label(view, md).errors == 0
    assert view.get_type_by_name("QMetaObject") is foreign
    assert str(view.get_data_var_at(md.find("Counter").address).type) == "struct QtMetaObject"
    assert view.query_metadata(adapter.STATE_KEY)["types_defined"] == ["QtMetaObject"]


def test_state_of_the_first_release_is_migrated():
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = _analyzed(view)
    view.define_user_type("QMetaObject", bn.Type("struct", 8, "struct QMetaObject"))
    view.store_metadata(adapter.LEGACY_KEY, {"classes": 1, "types_defined": ["QMetaObject"],
                                             "meta_objects": [[1, "Old"]], "revisions": [8]})
    assert adapter.view_state_found(view)
    _label(view, md, merge_stored=True)
    stored = view.query_metadata(adapter.STATE_KEY)
    _assert_clean_state(stored)
    assert stored["types_defined"] == ["QMetaObject"] and [1, "Old"] in stored["meta_objects"]
    assert stored["classes"] == len(md.classes) + 1 and stored["revisions"] == [8, 13]
    assert str(view.get_data_var_at(md.find("Counter").address).type) == "struct QMetaObject"
    # once the state key exists the legacy key is not read, and another state version counts as empty
    view.store_metadata(adapter.STATE_KEY, {"version": 2, "types_defined": ["QMetaObject"]})
    assert adapter._load_state(view)["types_defined"] == []
    assert not adapter.view_state_found(bn.BinaryView(b""))


def test_unreadable_state_counts_as_empty():
    class Hostile(dict):
        def get(self, *args):
            raise RuntimeError("corrupt")

    view = bn.BinaryView(b"")
    view.query_metadata = lambda key: Hostile(version=1)
    assert adapter._load_state(view) == {"types_defined": [], "helper_types": [], "layouts": [], "externals": [],
                                         "revisions": [], "meta_objects": []}
    assert any("ignored the stored state" in t for _l, t, _g in bn.LOG)


def test_long_class_names_are_not_symbols_and_comments_stay_short():
    builder = ImageBuilder(base=0x100000)  # room in .rodata for a 1 MiB class name
    builder.data_base = builder.rodata_base + 0x400000
    builder.text_base = builder.rodata_base + 0x500000
    long_name = "A" * (1 << 20)
    builder.add_class(FClass(long_name, slots=[FMethod("s")], constructors=[FMethod("", "", [("int", "x")])],
                             properties=[FProperty("p" * 5000, "int")]), 12)
    builder.add_class(FClass("Short", slots=[FMethod("s")]), 12)
    ctor_at, slot_at, read_at = (builder.code(b"\x55\xc3") for _ in range(3))
    view = view_from_image(builder.image(), builder.symbols)
    inputs, md = _analyzed(view)
    cls, short = md.find(long_name), md.find("Short")
    assert cls is not None and short is not None
    options = plugin.Options().apply_options("all")
    summary = adapter.apply_metadata(view, md, options)
    assert summary.errors == 0
    prop = cls.moc.properties[0]
    bindings = {ctor_at: Binding(ctor_at, cls.name, "constructor", cls.short_name, "medium",
                                 "qt_static_metacall CreateInstance case 0", cls.moc.constructors[0]),
                read_at: Binding(read_at, "Short", "READ accessor", prop.name, "medium", "case 0", None, prop),
                slot_at: Binding(slot_at, "Short", "slot", "s", "medium", "case 0", short.moc.methods[0])}
    adapter.apply_bindings(view, md, bindings, options, summary)
    names = [symbol.name for symbol in view.get_symbols()]
    assert names and all(len(name) <= MAX_NAME_CHARS + 64 for name in names)
    # the real names are applied as before
    assert {"Short::staticMetaObject", "qt_meta_stringdata_Short", "qt_meta_data_Short", "Short::s"} <= set(names)
    comments = list(view.comments.values()) + [text for func in view.functions for text in func.comments.values()]
    assert comments and all(len(text) <= 2 * MAX_NAME_CHARS + 256 for text in view.comments.values())
    assert all(len(text) <= MAX_TEXT_CHARS + 64 for func in view.functions for text in func.comments.values())
    assert view.comments[cls.address].startswith(f"[qt-meta] Q_OBJECT {'A' * MAX_NAME_CHARS}...\n")
    assert any(f"[qt-meta] {'A' * MAX_NAME_CHARS}...: constructor" in text
               for func in view.functions for text in func.comments.values())
    assert any("are not named: its name has 1048576 characters" in text for _level, text, _logger in bn.LOG)


def test_a_run_without_types_keeps_the_types_recorded_before():
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = _analyzed(view)
    _label(view, md)
    adapter.apply_metadata(view, md, plugin.Options().apply_options("methods"))  # defines no types
    assert view.query_metadata(adapter.STATE_KEY)["types_defined"] == ["QMetaObject"]
    _label(view, md)  # the plugin's own QMetaObject is still recognized
    assert str(view.get_data_var_at(md.find("Counter").address).type) == "struct QMetaObject"


def test_a_merged_state_keeps_the_class_count_of_a_larger_earlier_recovery(monkeypatch):
    view = view_from_fixture(load("qt693-elf-x86_64"))
    _inputs, md = _analyzed(view)
    # an earlier full recovery found 9000 classes but stored only the first of them (the list is capped)
    view.store_metadata(adapter.STATE_KEY, {"version": adapter.STATE_VERSION, "classes": 9000,
                                            "meta_objects": [[1, "Old"]], "revisions": [13]})
    _label(view, md, merge_stored=True)
    stored = view.query_metadata(adapter.STATE_KEY)
    _assert_clean_state(stored)
    assert stored["classes"] == 9000 and [1, "Old"] in stored["meta_objects"]
    # a corrupt or missing count falls back to the classes listed
    for value in ({"classes": True}, {"classes": -5}, {"classes": "9000"}, {}):
        view.store_metadata(adapter.STATE_KEY, {"version": adapter.STATE_VERSION, "meta_objects": [[1, "Old"]],
                                                **value})
        _label(view, md, merge_stored=True)
        assert view.query_metadata(adapter.STATE_KEY)["classes"] == len(md.classes) + 1, value
    # a state of another version counts as empty
    view.store_metadata(adapter.STATE_KEY, {"version": adapter.STATE_VERSION + 1, "classes": 9000})
    _label(view, md, merge_stored=True)
    assert view.query_metadata(adapter.STATE_KEY)["classes"] == len(md.classes)
    # a capped meta-object list is logged at warn level
    monkeypatch.setattr(adapter, "MAX_SUMMARY_META_OBJECTS", 1)
    bn.LOG.clear()
    _label(view, md)
    assert any(level == "warn" and f"lists the first 1 of {len(md.classes)} meta objects" in text
               for level, text, _g in bn.LOG), bn.LOG
