"""bn_adapter: the C++ ABI from the symbols, operator new in constructor cases, and exact connect pairing."""

from __future__ import annotations

import pytest

from qt_meta import bn_adapter as adapter
from qt_meta.core import constants as C
from qt_meta.core.connect import MethodIndex, pair_string_uses
from qt_meta.core.metacall import DispatchCase, bind_dispatch, method_prototype
from qt_meta.core.recover import analyze_image
from qt_meta.core.symbols import Symbol, SymbolTable

from bnviews import (Op, block, call, const, const_ptr, eq, if_, metacall_function, node, switch, synthetic_view, var,
                     view_from_fixture)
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
    import binaryninja as bn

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
