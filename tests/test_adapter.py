"""bn_adapter: view inputs, applying the metadata, and the IL evidence passes (on the fake API)."""

from __future__ import annotations

import binaryninja as bn
import pytest

from qt_meta import bn_adapter as adapter
from qt_meta.core.cgen import data_spans
from qt_meta.core.connect import AddressUse, ConnectEdge, MethodRef, StringUse, pair_address_uses
from qt_meta.core.errors import AnalysisCancelled
from qt_meta.core.metacall import Binding, DispatchCase, EmitNote, bind_dispatch
from qt_meta.core.metaobject import Layout
from qt_meta.core.model import EXTERNAL, INTERNAL, NONE, RUNTIME
from qt_meta.core.recover import analyze_image
from qt_meta.core.resolve import Resolver
from qt_meta.core.signatures import parse_signal_slot

from bnviews import (Op, block, call, const, eq, if_, metacall_function, node, set_activate, switch, symbol_address,
                     synthetic_view, var, view_from_fixture)
from mocgen import FClass, FMethod, ImageBuilder, sample_class
from qtfixtures import load


def analyzed(view):
    inputs = adapter.view_inputs(view)
    md = analyze_image(inputs.image, symbols=inputs.symbols, scan_ranges=inputs.scan_ranges, options=inputs.options,
                       arch=inputs.arch)
    return inputs, md


# --------------------------------------------------------------------------- inputs


def test_view_inputs_from_an_elf_fixture():
    fx = load("qt693-elf-x86_64")
    view = view_from_fixture(fx)
    inputs = adapter.view_inputs(view)
    assert inputs.arch == "x86_64" and inputs.options.layouts == (Layout.QT5, Layout.QT6)
    assert not inputs.options.runtime_links and inputs.image.ptrsize == 8
    names = {(s.address, s.name) for s in inputs.symbols}
    assert any("QObject16staticMetaObject" in name for _a, name in names)
    assert symbol_address(view, "_ZN11QMetaObject8activate") in inputs.activate
    sections = dict(view.sections)
    assert (sections[".text"].start, sections[".text"].end) not in inputs.scan_ranges
    assert (sections[".rodata"].start, sections[".rodata"].end) in inputs.scan_ranges
    assert all(lo != sections["extern"].start for lo, _hi in inputs.scan_ranges)


def test_view_inputs_from_a_pe_fixture():
    view = view_from_fixture(load("qt693-pe-x86_64"))
    inputs = adapter.view_inputs(view, scan=False, max_classes=7)
    assert inputs.options.layouts == (Layout.QT5, Layout.QT6_INDIRECT) and inputs.options.runtime_links
    assert not inputs.options.scan and inputs.options.max_classes == 7
    assert adapter.is_windows(view) and adapter.view_abi(view).msvc


def test_view_helpers():
    view = bn.BinaryView(b"\0" * 16, arch=bn.Architecture("aarch64", 8, bn.Endianness.BigEndian))
    assert adapter.view_arch(view) == (8, True) and adapter.arch_name(view) == "aarch64"
    view.arch = bn.Architecture("arm64", 8)
    assert adapter.arch_name(view) == "aarch64"
    view.arch = bn.Architecture("mips32", 4)
    assert adapter.arch_name(view) is None and adapter.view_arch(view) == (4, False)
    raw = bn.BinaryView(b"", view_type="Raw", parent_view=bn.BinaryView(b"", view_type="PE"))
    assert adapter.view_format(raw) == "PE" and adapter.is_windows(raw)
    assert adapter.view_format(bn.BinaryView(b"", view_type="Raw")) == "Raw"
    x86 = bn.BinaryView(b"", arch=bn.Architecture("x86", 4), platform=bn.Platform("windows-x86"))
    abi = adapter.view_abi(x86)
    assert abi.thiscall and abi.msvc and abi.ptrsize == 4 and abi.long_size == 4
    assert adapter.view_abi(bn.BinaryView(b"")).long_size == 8

    class Odd:
        address_size = 3
        arch = None
        endianness = None

    assert adapter.view_arch(Odd()) == (8, False)


def test_image_from_view():
    view = bn.BinaryView(b"abcdefgh", start=0x100, segments=[bn.Segment(0x100, 4, bn.SegmentFlag.SegmentReadable),
                                                             bn.Segment(0x104, 4, 0), bn.Segment(0x108, 0)])
    image = adapter.image_from_view(view)
    assert [(r.start, r.data) for r in image.regions] == [(0x100, b"abcd")]
    capped = adapter.image_from_view(bn.BinaryView(b"x" * 64), max_bytes=8)
    assert capped.regions == () and any("larger than" in t for _l, t, _g in bn.LOG)
    flat = bn.BinaryView(b"xy", start=0x10, segments=[])
    flat._segments = []
    assert [(r.start, r.data, r.writable) for r in adapter.image_from_view(flat).regions] == [(0x10, b"xy", True)]


def test_image_from_view_reads_only_file_backed_bytes():
    rw = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable
    view = bn.BinaryView(b"\x01" * 0x10020, start=0x1000,
                         segments=[bn.Segment(0x1000, 0x10000, rw, data_length=0x100),
                                   bn.Segment(0x11000, 0x20, rw, data_length=0)])
    requested = []
    original = view.read

    def recording(addr, length):
        requested.append(length)
        return original(addr, length)

    view.read = recording
    image = adapter.image_from_view(view)
    assert requested and max(requested) <= 0x100
    assert [(r.start, len(r.data), r.writable) for r in image.regions] == [(0x1000, 0x100, True)]


def test_scan_ranges_without_sections():
    assert adapter.scan_ranges(bn.BinaryView(b"")) is None
    view = bn.BinaryView(b"", sections=[bn.Section(".text", 0, 4, bn.SectionSemantics.ReadOnlyCodeSectionSemantics)])
    assert adapter.scan_ranges(view) is None


def test_view_symbols_fallback_and_kinds():
    view = bn.BinaryView(b"")
    view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.ImportedDataSymbol, 0x10, "QObject::staticMetaObject",
                                          raw_name="_ZN7QObject16staticMetaObjectE"))
    view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.ImportedFunctionSymbol, 0x20,
                                          "QMetaObject::activate(QObject*, QMetaObject const*, int, void**)"))
    view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.DataSymbol, 0x30, "not::staticMetaObjectX"))
    view.fail_symbols = True
    table, activate = adapter.view_symbols(view)
    assert len(table) == 0 and activate == []
    view.fail_symbols = False
    table, activate = adapter.view_symbols(view)
    assert {s.kind for s in table} == {"external"} and activate == [0x20]


# --------------------------------------------------------------------------- applying


@pytest.mark.parametrize("name", ["qt693-elf-x86_64", "qt5152-pe-x86_64", "qt624-pe-i686", "qt653-elf-s390x"])
def test_apply_metadata_labels_and_types_everything(name):
    fx = load(name)
    view = view_from_fixture(fx)
    inputs, md = analyzed(view)
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert summary.errors == 0 and not summary.cancelled
    counter = md.find("Counter")
    assert view.get_symbol_at(counter.address).name == "Counter::staticMetaObject"
    assert view.get_symbol_at(counter.record.stringdata).name == "qt_meta_stringdata_Counter"
    assert view.get_symbol_at(counter.record.data).name == "qt_meta_data_Counter"
    assert view.get_symbol_at(md.find("fx::Worker").record.data).name == "qt_meta_data_fx__Worker"
    assert str(view.get_data_var_at(counter.address).type) == "struct QMetaObject"
    assert view.get_type_by_name("QMetaObject").width == counter.record.size
    header = "QByteArrayData" if fx.revision <= 8 else "QtMocString"
    assert str(view.get_data_var_at(counter.record.stringdata).type) == f"struct {header}[{len(counter.strings):#x}]"
    for span in data_spans(counter.moc):
        typed = view.get_data_var_at(counter.record.data + 4 * span.index)
        assert typed is not None and span.type_name in str(typed.type)
    func = view.get_function_at(counter.static_metacall)
    assert func is not None and func.name == "Counter::qt_static_metacall"
    assert str(func.type).startswith("void (struct QObject* _o, enum QMetaObjectCall _c")
    assert "Q_OBJECT Counter" in view.get_comment_at(counter.address)
    stored = view.query_metadata(adapter.METADATA_KEY)
    assert stored["classes"] == 6 and stored["types_defined"] == ["QMetaObject"]
    rows = dict(summary.rows())
    assert int(rows["Symbols named"]) >= 18 and int(rows["Functions named"]) == 5 and view.undo_groups >= 1
    again = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert again.symbols == 0 and again.functions_named == 0 and again.comments == 0


def test_apply_keeps_user_names_types_and_foreign_types():
    fx = load("qt693-elf-x86_64")
    view = view_from_fixture(fx)
    inputs, md = analyzed(view)
    counter = md.find("Counter")
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, counter.address, "my_meta"))
    view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.DataSymbol, counter.record.data, "data_1234"))
    view.define_user_type("QMetaObject", bn.Type("struct", 8, "struct QMetaObject"))
    view.data_vars[counter.record.stringdata] = bn.DataVariable(counter.record.stringdata,
                                                                bn.Type("primitive", 1, "uint8_t"), False)
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert view.get_symbol_at(counter.address).name == "my_meta" and summary.names_kept >= 1
    assert view.get_symbol_at(counter.record.data).name == "qt_meta_data_Counter"
    assert str(view.get_data_var_at(counter.address).type) == "struct QtMetaObject"
    assert str(view.get_data_var_at(counter.record.stringdata).type) == "uint8_t" and summary.data_vars_kept == 1
    assert view.query_metadata(adapter.METADATA_KEY)["types_defined"] == ["QtMetaObject"]


def test_label_keeps_helper_types_defined_elsewhere():
    fx = load("qt693-elf-x86_64")
    view = view_from_fixture(fx)
    inputs, md = analyzed(view)
    mine = bn.Type("struct", 4, "struct QByteArrayData")
    qobject = bn.Type("struct", 16, "struct QObject")
    view.define_user_type("QByteArrayData", mine)
    view.define_user_type("QObject", qobject)
    original = view.parse_types_from_string

    def with_forward_declaration(text, *args, **kwargs):  # Binary Ninja may return the forward declaration
        result = original(text, *args, **kwargs)
        result.types[bn.QualifiedName("QObject")] = bn.Type("struct", 0, "struct QObject")
        return result

    view.parse_types_from_string = with_forward_declaration
    label = adapter.ApplyOptions(name_methods=False, connect_refs=False)
    summary = adapter.apply_metadata(view, md, label)
    assert summary.errors == 0
    assert view.get_type_by_name("QByteArrayData") is mine and view.get_type_by_name("QObject") is qobject
    assert view.get_type_by_name("QtMocHeader") is not None and view.get_type_by_name("QMetaObject") is not None
    assert any(t == "kept the existing type QByteArrayData" for _l, t, _g in bn.LOG)
    helpers = view.query_metadata(adapter.METADATA_KEY)["helper_types"]
    assert "QtMocHeader" in helpers and "QByteArrayData" not in helpers and "QObject" not in helpers
    # the plugin's own types are redefined by a later run, without a "kept" message
    clean = view_from_fixture(fx)
    first = adapter.apply_metadata(clean, md, label)
    logged = len(bn.LOG)
    second = adapter.apply_metadata(clean, md, label)
    assert second.types_defined == first.types_defined > 0
    assert not any(t.startswith("kept the existing type") for _l, t, _g in bn.LOG[logged:])
    assert {"QMetaObject", "QByteArrayData", "QtMocHeader"} <= \
        set(clean.query_metadata(adapter.METADATA_KEY)["helper_types"])


def test_apply_options_and_failures(monkeypatch):
    fx = load("qt683-elf-x86_64")
    view = view_from_fixture(fx)
    inputs, md = analyzed(view)
    options = adapter.ApplyOptions(label_tables=False, type_tables=False, comment_classes=False, type_methods=False)
    summary = adapter.apply_metadata(view, md, options)
    assert summary.data_vars == 0 and summary.symbols == 0 and summary.functions_named == 5
    assert view.query_metadata(adapter.METADATA_KEY)["types_defined"] == []
    view = view_from_fixture(fx)
    original = view.define_user_type

    def broken(name, type_obj):
        if str(name) == "QtMocString":
            raise ValueError("refused")
        original(name, type_obj)

    view.define_user_type = broken
    view.platform = None
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert summary.errors >= 1 and summary.functions_created == 0
    assert any("could not define the type QtMocString" in t for _l, t, _g in bn.LOG)


def test_apply_cancellation_reverts():
    view = view_from_fixture(load("qt653-elf-x86_64"))
    inputs, md = analyzed(view)
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions(), cancelled=lambda: True)
    assert summary.cancelled and summary.reverted and view.reverted == 1
    with pytest.raises(KeyError):
        view.query_metadata(adapter.METADATA_KEY)


def test_apply_without_classes_and_with_errors(monkeypatch):
    view = bn.BinaryView(b"")
    md = analyze_image(adapter.image_from_view(view))
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert summary.types_defined == 0
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = analyzed(view)
    monkeypatch.setattr(adapter, "class_comment", lambda cls: 1 / 0)
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert summary.errors == 6
    monkeypatch.setattr(adapter, "MAX_LOGGED_ERRORS", 2)
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert any("more errors follow" in t for _l, t, _g in bn.LOG)


def test_undo_without_transactions():
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = analyzed(view)
    view.undoable_transaction = None
    adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert view.undo_groups >= 1
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions(), cancelled=lambda: True)
    assert summary.reverted
    view.revert_undo_actions = None
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions(), cancelled=lambda: True)
    assert summary.cancelled and not summary.reverted


# --------------------------------------------------------------------------- IL evidence


def test_activate_calls_and_signal_names():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    set_activate(view, code[0], code[0] + 8, activate, counter.record, 0)
    set_activate(view, code[1], code[1] + 8, activate, counter.record, 1, blocks=2)
    func = view.add_fake_function(code[2])
    func.parameters[(code[2] + 4, 1)] = bn.RegisterValue(0, 0, bn.RegisterValueType.StackFrameOffset)
    view.add_code_ref(code[2] + 4, activate, code[2])
    view.add_code_ref(code[3] + 4, activate, None)

    class Broken(bn.Function):
        def get_parameter_at(self, addr, func_type, i, arch=None):
            raise RuntimeError("no IL")

    view._functions[code[4]] = Broken(view, code[4])
    view.add_code_ref(code[4] + 4, activate, code[4])
    view.add_code_ref(code[0] + 8, activate, code[0])  # the same call site twice
    messages = []
    calls = adapter.activate_calls(view, [activate], progress=messages.append)
    assert [(c.function, c.index, c.blocks) for c in calls] == [(code[0], 0, 1), (code[1], 1, 2)]
    assert messages == ["Found 2 QMetaObject::activate calls"]
    with pytest.raises(AnalysisCancelled):
        adapter.activate_calls(view, [activate], cancelled=lambda: True)


def test_dispatch_cases_from_hlil():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    internal = adapter.is_internal_function(view)
    tree = block(
        if_(eq(var(c), const(0)),
            switch(node(Op.HLIL_ZX, src=var(ident)), [
                ([0], block(call(code[0], var(o)))),
                ([3, 4], call(code[3], var(o), tail=True)),
                ([5], call(activate, imported=False)),
                ([6], call(0x123, imported=True))])),
        if_(eq(const(1), var(c), negate=True), node(Op.HLIL_NOP),
            if_(eq(var(ident), const(0)), call(code[5]), if_(eq(var(ident), const(1)), call(code[6])))),
        switch(var(c), [([4], switch(var(ident), [([0], call(code[7]))]))]),
        if_(eq(var(a), const(9)), call(code[1])),
        switch(var(a), [([1], call(code[2]))]))
    func.hlil_root = tree
    cases = adapter.dispatch_cases(func, internal)
    assert cases == [
        DispatchCase(0, 0, (code[0],)), DispatchCase(0, 3, (code[3],)), DispatchCase(0, 4, (code[3],)),
        DispatchCase(0, 5, ()), DispatchCase(0, 6, ()),
        DispatchCase(1, 0, (code[5],)), DispatchCase(1, 1, (code[6],)), DispatchCase(4, 0, (code[7],))]
    bindings = bind_dispatch(analyzed(view)[1].find("Counter"), cases)
    assert ("Counter::valueChanged", code[0]) in [(b.name, b.address) for b in bindings]
    func.hlil_root = None
    assert adapter.dispatch_cases(func, internal) == []
    broken = node(Op.HLIL_NOP)
    broken.broken = True
    func.hlil_root = block(broken, if_(eq(var(c), const(0)), call(code[0])))
    assert adapter.dispatch_cases(func, internal) == []
    deep = call(code[0])
    for _ in range(300):
        deep = block(deep)
    func.hlil_root = deep
    assert adapter.dispatch_cases(func, internal) == []


def test_is_internal_function():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    check = adapter.is_internal_function(view)
    thunk = view.add_fake_function(code[1])
    thunk.thunk = True
    assert check(code[0]) and not check(code[1]) and not check(activate) and not check(counter.record)
    view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.ImportedFunctionSymbol, code[2], "memcpy"))
    assert not check(code[2]) and check(code[0])


def test_string_and_address_uses():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    image = adapter.image_from_view(view)
    func = view.add_fake_function(code[0])
    view.add_code_ref(code[0] + 4, signal_string, code[0])
    view.add_code_ref(code[0] + 12, slot_string, code[0])
    view.add_code_ref(code[1] + 4, slot_string, None)
    strings, uses = adapter.string_uses(view, image)
    assert [s.signature for s in strings] == ["valueChanged(int)", "show(int)"]
    assert strings[0].location == "main.cpp:3"
    assert [(u.function, u.site, u.string.code) for u in uses] == [(code[0], code[0] + 4, "2"),
                                                                    (code[0], code[0] + 12, "1")]
    with pytest.raises(AnalysisCancelled):
        adapter.string_uses(view, image, cancelled=lambda: True)
    view.add_code_ref(code[0] + 20, code[5], code[0])
    view.add_code_ref(code[0] + 24, code[5], code[0])
    view.callees[code[0] + 24] = [code[5]]
    view.add_code_ref(code[0] + 28, code[5], None)

    def callees(addr, func=None, arch=None):
        if addr == code[0] + 32:
            raise RuntimeError("no instruction")
        return view.callees.get(addr, [])

    view.add_code_ref(code[0] + 32, code[5], code[0])
    view.get_callees = callees
    found = adapter.address_uses(view, [code[5]])
    assert [(u.function, u.site, u.target) for u in found] == [(code[0], code[0] + 20, code[5])]
    with pytest.raises(AnalysisCancelled):
        adapter.address_uses(view, [code[5]], cancelled=lambda: True)
    assert func.start == code[0]


def test_runtime_links_from_dynamic_initializers():
    fx = load("qt5152-pe-x86_64")
    view = view_from_fixture(fx)
    inputs, md = analyzed(view)
    counter, display, point3, point = (md.find(n) for n in ("Counter", "Display", "Point3", "Point"))
    assert counter.superclass.kind == RUNTIME and point3.superclass.kind == NONE
    init = fx.function("_GLOBAL__sub_I") or 0x140004000
    func = view.add_fake_function(init)
    func.blocks = [(init, init + 0x100)]
    slot = next(s.address for s in inputs.symbols if "QObject16staticMetaObject" in s.name)
    # Counter: mov rax, [import slot]; mov [Counter::staticMetaObject], rax
    view.add_code_ref(init + 0x14, counter.address, init)
    func.llil_ops[init + 0x14] = bn.LowLevelILOperation.LLIL_STORE
    func.constants[init + 0x10] = [bn.ConstantReference(slot, 8, True, False)]
    # Point3: lea rax, [Point::staticMetaObject]; mov [Point3::staticMetaObject], rax
    view.add_code_ref(init + 0x24, point3.address, init)
    func.constants[init + 0x20] = [bn.ConstantReference(point.address, 8, True, False)]
    func.constants[init + 0x24] = [bn.ConstantReference(point3.address, 8, True, False)]
    # Display: only read (an activate call takes its address): not a store
    view.add_code_ref(init + 0x34, display.address, init)
    func.llil_ops[init + 0x34] = bn.LowLevelILOperation.LLIL_CALL
    view.add_code_ref(init + 0x44, display.address, None)

    class Broken(bn.Function):
        def get_low_level_il_at(self, addr, arch=None):
            raise RuntimeError("no IL")

    view._functions[init + 0x1000] = Broken(view, init + 0x1000)
    view.add_code_ref(init + 0x1004, display.address, init + 0x1000)
    resolver = Resolver(inputs.image, inputs.symbols, {c.address: c.parsed for c in md.classes}, inputs.arch, True)
    updated = adapter.resolve_runtime_links(view, md, resolver)
    by_name = updated.by_name
    assert (by_name["Counter"].superclass.kind, by_name["Counter"].superclass.name) == (EXTERNAL, "QObject")
    assert by_name["Counter"].superclass.via == "dynamic initializer, import slot"
    assert (by_name["Point3"].superclass.kind, by_name["Point3"].superclass.name) == (INTERNAL, "Point")
    assert by_name["Display"].superclass.kind == RUNTIME
    assert adapter.resolve_runtime_links(view_from_fixture(load("qt693-elf-x86_64")), *analyzed(
        view_from_fixture(load("qt693-elf-x86_64")))[1:], resolver) is not None
    with pytest.raises(AnalysisCancelled):
        adapter.resolve_runtime_links(view, md, resolver, cancelled=lambda: True)


def test_runtime_links_nothing_to_change():
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = analyzed(view)
    resolver = Resolver(inputs.image, inputs.symbols, {c.address: c.parsed for c in md.classes})
    assert adapter.resolve_runtime_links(view, md, resolver) is md


def test_previous_instructions():
    view = bn.BinaryView(b"\0" * 64, start=0)
    func = view.add_fake_function(0)
    func.blocks = [(0, 0x20)]
    assert adapter._previous_instructions(view, func, 0x10, 2) == [0x8, 0xC, 0x10]
    assert adapter._previous_instructions(view, func, 0x30, 2) == [0x30]
    view.instruction_length = 0
    assert adapter._previous_instructions(view, func, 0x10, 2) == [0, 0x10]


# --------------------------------------------------------------------------- bindings and connections


def test_apply_bindings_names_and_types():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    inputs, md = analyzed(view)
    cls = md.find("Counter")
    view.add_fake_function(code[0])
    view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, code[2], "keep_me"))
    view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.FunctionSymbol, code[3], "sub_" + format(code[3], "x")))
    bindings = {code[0]: Binding(code[0], "Counter", "signal", "valueChanged", "high", "activate", cls.moc.methods[0]),
                code[1]: Binding(code[1], "Counter", "method", "tagged", "medium", "case", cls.moc.methods[8]),
                code[2]: Binding(code[2], "Counter", "slot", "setValue", "medium", "case", cls.moc.methods[3]),
                code[3]: Binding(code[3], "Counter", "READ accessor", "value", "medium", "case", None,
                                 cls.moc.properties[0]),
                0x5: Binding(0x5, "Counter", "slot", "x", "medium", "case", cls.moc.methods[3])}
    summary = adapter.ApplySummary()
    adapter.apply_bindings(view, md, bindings, adapter.ApplyOptions(), summary)
    assert view.get_function_at(code[0]).name == "Counter::valueChanged"
    assert str(view.get_function_at(code[0]).type) == "void (struct Counter* this, int32_t newValue)"
    assert view.get_function_at(code[1]).type is None  # fx::Channel: ambiguous, only named
    assert view.get_function_at(code[2]).name == "keep_me" and view.get_function_at(code[3]).name == "Counter::value"
    assert "[qt-meta] Counter: signal void valueChanged(int newValue)" in view.get_function_at(code[0]).comments[code[0]]
    assert summary.functions_created == 3 and summary.functions_named == 3 and summary.names_kept == 1
    assert summary.errors == 0
    with pytest.raises(AnalysisCancelled):
        adapter.apply_bindings(view, md, bindings, adapter.ApplyOptions(), adapter.ApplySummary(),
                               cancelled=lambda: True)
    view.parse_type_string = lambda text, import_dependencies=True: 1 / 0
    errors = adapter.ApplySummary()
    adapter.apply_bindings(view, md, {code[0]: bindings[code[0]]}, adapter.ApplyOptions(), errors)
    assert errors.errors == 1
    view.get_symbol_at = lambda addr, namespace=None: 1 / 0
    failing = adapter.ApplySummary()
    adapter.apply_bindings(view, md, {code[0]: bindings[code[0]]}, adapter.ApplyOptions(), failing)
    assert failing.errors == 1


def test_method_functions_and_refs():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    inputs, md = analyzed(view)
    cls = md.find("Counter")
    bindings = {code[0]: Binding(code[0], "Counter", "signal", "valueChanged", "high", "a", cls.moc.methods[0]),
                code[1]: Binding(code[1], "Counter", "constructor", "Counter", "medium", "c", cls.moc.constructors[0]),
                code[2]: Binding(code[2], "Counter", "READ accessor", "value", "medium", "c", None,
                                 cls.moc.properties[0]),
                code[3]: Binding(code[3], "Gone", "slot", "x", "medium", "c", cls.moc.methods[3])}
    functions = adapter.method_functions(bindings)
    assert functions == {("Counter", 0): code[0], ("Gone", 3): code[3]}
    refs = adapter.method_refs(md, functions)
    assert refs == {code[0]: MethodRef("Counter", 0, "signal", "valueChanged(int)")}


def test_apply_connections():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    for address in code[:4]:
        view.add_fake_function(address)
    sig = MethodRef("Counter", 0, "signal", "valueChanged(int)")
    slot = MethodRef("Display", 0, "slot", "show(int)")
    edges = [ConnectEdge("string", code[0], code[0] + 4, "SIGNAL(valueChanged(int))", "SLOT(show(int))", (sig,),
                         (slot,), "main.cpp:3"),
             ConnectEdge("string", 0x77, 0x78, "a", "b"),
             ConnectEdge("string", code[3], code[3] + 4, "SIGNAL(x())", "SLOT(y())", (sig,), (sig, slot))]
    functions = {("Counter", 0): code[1], ("Display", 0): code[2]}
    notes = [EmitNote(code[3], code[3] + 8, "Counter", "valueChanged(int)"), EmitNote(0x99, 0x9A, "C", "s()")]
    unpaired = [StringUse(code[3], code[3] + 12, parse_signal_slot(b"1show(int)", slot_string)),
                StringUse(0x99, 0x9A, parse_signal_slot(b"1show(int)", slot_string))]
    summary = adapter.ApplySummary()
    adapter.apply_connections(view, edges, notes, functions, {code[1]: code[1] + 6}, summary, string_only=unpaired)
    connect_site = view.get_function_at(code[0])
    assert connect_site.comments[code[0] + 4].endswith(
        "connect: Counter::valueChanged(int) -> Display::show(int) [main.cpp:3]")
    assert (code[0] + 4, code[1]) in connect_site.code_refs_added and (code[0] + 4, code[2]) in \
        connect_site.code_refs_added
    assert view.get_function_at(code[1]).code_refs_added == [(code[1] + 6, code[2])]
    other = view.get_function_at(code[3])
    assert other.comments[code[3] + 8] == "[qt-meta] emit Counter::valueChanged(int)"
    assert other.comments[code[3] + 12] == "[qt-meta] uses SLOT(show(int))"
    assert summary.code_refs == 6 and summary.comments == 4
    view.get_function_at(code[0]).add_user_code_ref = lambda a, b, arch=None: 1 / 0
    failing = adapter.ApplySummary()
    adapter.apply_connections(view, edges[:1], [], functions, {}, failing)
    assert failing.errors == 1


def test_apply_connections_skips_references_for_ambiguous_edges():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    for address in code[:2]:
        view.add_fake_function(address)
    refs = tuple(MethodRef(f"C{n}", 0, "signal", "a()") for n in range(5))  # 5 of 5,000 candidates kept
    functions = {(ref.class_name, 0): code[1] for ref in refs}  # every kept candidate has a function
    edge = ConnectEdge("string", code[0], code[0] + 4, "SIGNAL(a())", "SLOT(a())", refs, refs, "", (), 5000, 5000)
    summary = adapter.ApplySummary()
    adapter.apply_connections(view, [edge], [], functions, {}, summary)
    site = view.get_function_at(code[0])
    assert summary.code_refs == 0 and site.code_refs_added == []
    assert "ambiguous: 5000 classes" in site.comments[code[0] + 4] and summary.comments == 1
    few = ConnectEdge("string", code[0], code[0] + 8, "SIGNAL(a())", "SLOT(a())", refs[:2], refs[:1], "", (), 2, 1)
    adapter.apply_connections(view, [few], [], functions, {}, summary)
    assert summary.code_refs == 3  # up to MAX_CANDIDATES per side the candidates are still referenced


def test_apply_connections_can_be_cancelled():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    view.add_fake_function(code[0])
    edges = [ConnectEdge("string", code[0], code[0] + 4 * i, "SIGNAL(a())", "SLOT(b())") for i in range(600)]
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 2  # cancelled at the third poll (every 256 edges)

    summary = adapter.ApplySummary()
    with pytest.raises(AnalysisCancelled):
        adapter.apply_connections(view, edges, [], {}, {}, summary, cancelled=cancelled)
    assert len(polls) == 3 and view.reverted == 1  # the undo group is reverted
    assert view.get_function_at(code[0]).comments == {}
    adapter.apply_connections(view, edges[:3], [], {}, {}, summary, cancelled=lambda: False)
    assert len(view.get_function_at(code[0]).comments) == 3


def test_remove_comments():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func = view.add_fake_function(code[0])
    func.set_comment_at(code[0], "user\n[qt-meta] emit x")
    func.set_comment_at(code[0] + 4, "plain")
    view.set_comment_at(counter.record, "[qt-meta] Q_OBJECT Counter")
    view.set_comment_at(counter.data, "nothing to do")
    view.set_comment_at(counter.stringdata, "a [qt-meta] in the middle")
    messages = []
    for index in range(2100):
        view.add_fake_function(code[0] + 0x1000 + index)
    assert adapter.remove_comments(view, progress=messages.append) == 2
    assert func.comments[code[0]] == "user" and view.comments[counter.record] == ""
    assert messages and messages[0].startswith("Removing comments")
    with pytest.raises(AnalysisCancelled):
        adapter.remove_comments(view, cancelled=lambda: True)


def test_logging_and_ui(monkeypatch):
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", adapter.LOGGER_NAME)
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False
    for kwargs, icon in (({"error": True}, bn.MessageBoxIcon.ErrorIcon), ({"warning": True}, bn.MessageBoxIcon.WarningIcon),
                         ({}, bn.MessageBoxIcon.InformationIcon)):
        adapter.show_message("T", "x", **kwargs)
        assert bn.MESSAGES[-1][3] == icon
    view = bn.BinaryView(b"")
    adapter.show_report(view, "t", "md", "pt")
    adapter.show_report(None, "t2", "md", "pt")
    assert bn.REPORTS[-2][0] is view and bn.REPORTS[-1][0] is None
    assert adapter.is_default_name("sub_401000") and adapter.is_default_name("data_1f")
    assert not adapter.is_default_name("sub_main") and not adapter.is_default_name("main")


def test_merged_summary_and_clone_mapping():
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = analyzed(view)
    adapter.apply_metadata(view, md, adapter.ApplyOptions())
    single = type(md)(md.classes[:1], md.ptrsize, md.big_endian)
    adapter.apply_metadata(view, single, adapter.ApplyOptions(), merge_stored=True)
    stored = view.query_metadata(adapter.METADATA_KEY)
    assert stored["classes"] == 6 and stored["types_defined"] == ["QMetaObject"]
    adapter.apply_metadata(view, single, adapter.ApplyOptions())
    assert view.query_metadata(adapter.METADATA_KEY)["classes"] == 1
    synthetic, builder, counter, display, activate, _s, _t, code = synthetic_view()
    _inputs, smd = analyzed(synthetic)
    cls = smd.find("Counter")
    add = cls.moc.methods[6]
    assert add.name == "add" and not add.cloned and cls.moc.methods[7].cloned
    bindings = {code[0]: Binding(code[0], "Counter", "method", "add", "medium", "case", add)}
    assert adapter.method_functions(bindings, smd) == {("Counter", 6): code[0], ("Counter", 7): code[0]}
    assert adapter.method_functions(bindings) == {("Counter", 6): code[0]}


def test_dispatch_not_equal_branches():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    func.hlil_root = if_(eq(var(c), const(0)), if_(eq(var(ident), const(2), negate=True), call(code[1]),
                                                   call(code[2])))
    cases = adapter.dispatch_cases(func, adapter.is_internal_function(view))
    assert cases == [DispatchCase(0, 2, (code[2],))]


def test_dispatch_through_copies():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    copy_c = bn.Variable(func, 1, 10, 10)
    copy_id = bn.Variable(func, 1, 11, 11)
    second = bn.Variable(func, 1, 12, 12)
    func.hlil_root = block(
        node(Op.HLIL_VAR_INIT, dest=copy_c, src=var(c)),
        node(Op.HLIL_ASSIGN, dest=var(copy_id), src=node(Op.HLIL_ZX, src=var(ident))),
        node(Op.HLIL_VAR_INIT, dest=second, src=var(copy_id)),
        node(Op.HLIL_ASSIGN, dest=node(Op.HLIL_DEREF, src=var(a)), src=var(ident)),
        if_(eq(var(copy_c), const(0)), switch(var(second), [([1], call(code[4]))])))
    cases = adapter.dispatch_cases(func, adapter.is_internal_function(view))
    assert cases == [DispatchCase(0, 1, (code[4],))]
    assert adapter._copies(func.hlil_root, None) == []


def test_mach_o_layout_with_tables_in_the_text_segment():
    """Mach-O keeps the string tables, data arrays and C strings in sections of the executable __TEXT segment."""
    builder = ImageBuilder()
    builder.data_base = builder.text_base + 0x10000  # __DATA_CONST after __TEXT
    base = builder.extern("__ZN7QObject16staticMetaObjectE")
    placed = builder.add_class(sample_class(), 12, superdata=base)
    cstrings = builder.rodata_base + len(builder.rodata)
    builder.rodata += b"\x002valueChanged(int)\0"
    image = builder.image()
    lo, hi = image.start, image.end
    data = bytearray(hi - lo)
    for region in image.regions:
        data[region.start - lo:region.end - lo] = region.data
    rx = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable
    rw = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable
    text_end = builder.text_base + len(builder.text)
    segments = [bn.Segment(builder.rodata_base, text_end - builder.rodata_base, rx),
                bn.Segment(builder.data_base, len(builder.data), rw),
                bn.Segment(builder.extern_base, 8, bn.SegmentFlag.SegmentReadable)]
    sections = [bn.Section("__const", builder.rodata_base, cstrings - builder.rodata_base,
                           bn.SectionSemantics.ReadOnlyDataSectionSemantics),
                bn.Section("__cstring", cstrings, 20, bn.SectionSemantics.ReadOnlyDataSectionSemantics),
                bn.Section("__text", builder.text_base, len(builder.text), bn.SectionSemantics.ReadOnlyCodeSectionSemantics),
                bn.Section("__DATA_CONST.__const", builder.data_base, len(builder.data),
                           bn.SectionSemantics.ReadWriteDataSectionSemantics)]
    view = bn.BinaryView(bytes(data), start=lo, segments=segments, sections=sections, view_type="Mach-O",
                         platform=bn.Platform("mac-x86_64", bn.Architecture()))
    for symbol in builder.symbols:
        view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.ExternalSymbol, symbol.address, symbol.name))
    inputs, md = analyzed(view)
    assert inputs.options.layouts == (Layout.QT5, Layout.QT6) and not inputs.options.runtime_links
    counter = md.find("Counter")
    assert counter is not None and counter.address == placed.record
    assert (counter.superclass.kind, counter.superclass.name) == (EXTERNAL, "QObject")
    strings, _uses = adapter.string_uses(view, inputs.image, inputs.scan_ranges)
    assert [s.signature for s in strings] == ["valueChanged(int)"]
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    assert summary.errors == 0 and view.get_symbol_at(placed.data).name == "qt_meta_data_Counter"


# --------------------------------------------------------------------------- cancellation and progress


def test_view_inputs_poll_cancellation_and_report_progress():
    view = view_from_fixture(load("qt693-elf-x86_64"))
    with pytest.raises(AnalysisCancelled):
        adapter.view_inputs(view, cancelled=lambda: True)
    messages = []
    inputs = adapter.view_inputs(view, cancelled=lambda: False, progress=messages.append)
    segments = len(view.segments)
    assert [m for m in messages if m.startswith("Reading the view")] == [
        f"Reading the view (segment {n}/{segments})" for n in range(1, segments + 1)]
    assert inputs.image.regions and inputs.activate


def test_large_segments_are_read_in_chunks(monkeypatch):
    monkeypatch.setattr(adapter, "READ_CHUNK", 16)
    data = bytes(range(256)) * 2
    view = bn.BinaryView(data, start=0x1000, segments=[bn.Segment(0x1000, len(data), bn.SegmentFlag.SegmentReadable)])
    lengths = []
    original = view.read

    def recording(addr, length):
        lengths.append(length)
        return original(addr, length)

    view.read = recording
    polls = []
    image = adapter.image_from_view(view, cancelled=lambda: bool(polls.append(1)))
    assert image.regions[0].data == data and max(lengths) == 16 and len(lengths) == len(data) // 16
    assert len(polls) >= len(data) // 16  # polled between the chunks of the segment
    polls.clear()
    with pytest.raises(AnalysisCancelled):
        adapter.image_from_view(view, cancelled=lambda: bool(polls.append(1)) or len(polls) > 5)
    assert len(polls) == 6  # stopped in the middle of the segment
    view.read = lambda addr, length: original(addr, length) if addr < 0x1000 + 64 else b""
    assert adapter.image_from_view(view).regions[0].data == data[:64]  # a short read ends the bytes


def test_view_symbols_poll_cancellation(monkeypatch):
    monkeypatch.setattr(adapter, "POLL_SYMBOLS", 8)
    view = bn.BinaryView(b"")
    for index in range(100):
        view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.DataSymbol, 0x10 + index, f"symbol{index}"))
    polls = []
    with pytest.raises(AnalysisCancelled):
        adapter.view_symbols(view, cancelled=lambda: bool(polls.append(1)) or len(polls) > 3)
    assert len(polls) == 4
    messages = []
    adapter.view_symbols(view, progress=messages.append)
    assert messages[:2] == ["Reading symbols (8)", "Reading symbols (16)"] and len(messages) == 12


def test_dispatch_walk_is_bounded_and_cancellable(monkeypatch):
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    cases = [([k], block(call(code[k % 8], var(o)))) for k in range(400)]
    func.hlil_root = block(if_(eq(var(c), const(0)), switch(var(ident), cases)))
    internal = adapter.is_internal_function(view)
    visited = []
    original = adapter._children
    monkeypatch.setattr(adapter, "_children", lambda instr: visited.append(1) or original(instr))
    assert len(adapter.dispatch_cases(func, internal)) == 400
    full = len(visited)
    cap = full * 3 // 4  # the search for copies of _c and _id reads the whole tree first, then the cases
    monkeypatch.setattr(adapter, "MAX_DISPATCH_NODES", cap)
    visited.clear()
    bounded = adapter.dispatch_cases(func, internal)
    assert len(visited) <= cap and 0 < len(bounded) < 400  # every pass shares one allowance
    monkeypatch.setattr(adapter, "MAX_DISPATCH_NODES", full)
    complete = adapter.dispatch_cases(func, internal)
    assert all(case in complete for case in bounded if case.callees) and len(complete) == 400
    assert any(level == "warn" and "the walk stopped" in t for level, t, _g in bn.LOG)
    monkeypatch.setattr(adapter, "POLL_NODES", 16)
    polls = []
    with pytest.raises(AnalysisCancelled):
        adapter.dispatch_cases(func, internal, cancelled=lambda: bool(polls.append(1)) or len(polls) > 3)
    assert len(polls) == 4  # polled every 16 instructions


def test_a_dispatch_walk_cut_short_warns_and_a_complete_one_does_not(monkeypatch):
    # the walk limit drops the cases after it, so the user must see it: a warning (shown by default), not a debug line
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    func.hlil_root = block(if_(eq(var(c), const(0)), switch(var(ident), [([k], block(call(code[k % 8], var(o))))
                                                                         for k in range(40)])))
    internal = adapter.is_internal_function(view)
    walks = []

    class Recording(adapter._Walk):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            walks.append(self)

    monkeypatch.setattr(adapter, "_Walk", Recording)
    complete = adapter.dispatch_cases(func, internal)
    used = walks[-1].visited
    assert len(complete) == 40 and not walks[-1].stopped

    def walk_warnings() -> list:
        return [(level, t) for level, t, _g in bn.LOG if "the walk stopped" in t]

    monkeypatch.setattr(adapter, "MAX_DISPATCH_NODES", used)  # exactly enough: every case read, nothing to report
    bn.LOG.clear()
    assert adapter.dispatch_cases(func, internal) == complete and not walks[-1].stopped
    assert walk_warnings() == []
    for limit in (used - 1, used // 2):  # one instruction short, and half the function
        monkeypatch.setattr(adapter, "MAX_DISPATCH_NODES", limit)
        bn.LOG.clear()
        cut = adapter.dispatch_cases(func, internal)
        assert walks[-1].stopped and all(case in complete for case in cut if case.callees)
        assert walk_warnings() == [("warn", f"qt_static_metacall at {func.start:#x}: the walk stopped after {limit} "
                                            "IL instructions; the methods of the cases after that point are not named")]
    assert len(cut) < 40  # half the function: the later cases are dropped, and the warning says so


def test_apply_bindings_and_connections_report_progress():
    view, builder, counter, display, activate, signal_string, slot_string, code = synthetic_view()
    inputs, md = analyzed(view)
    cls = md.find("Counter")
    bindings = {code[i]: Binding(code[i], "Counter", "slot", "setValue", "medium", "case", cls.moc.methods[3],
                                 class_address=cls.address) for i in range(3)}
    messages = []
    adapter.apply_bindings(view, md, bindings, adapter.ApplyOptions(), adapter.ApplySummary(),
                           progress=messages.append)
    assert messages == ["Naming methods (0/3)"]
    view.add_fake_function(code[4])
    edges = [ConnectEdge("string", code[4], code[4] + 4 * i, "SIGNAL(a())", "SLOT(b())") for i in range(300)]
    notes = [EmitNote(code[4], code[4] + 0x800, "Counter", "valueChanged(int)")]
    unpaired = [StringUse(code[4], code[4] + 0x900, parse_signal_slot(b"1show(int)", slot_string))]
    messages.clear()
    adapter.apply_connections(view, edges, notes, {}, {}, adapter.ApplySummary(), string_only=unpaired,
                              progress=messages.append)
    assert messages == ["Annotating connections (0/302)", "Annotating connections (256/302)"]


def test_apply_bindings_builds_the_enum_lookup_once_per_class(monkeypatch):
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    inputs, md = analyzed(view)
    cls = md.find("Counter")
    built = []
    original = adapter.class_enum_types
    monkeypatch.setattr(adapter, "class_enum_types", lambda c: built.append(c.address) or original(c))
    bindings = {code[i]: Binding(code[i], "Counter", "slot", "setValue", "medium", "case", cls.moc.methods[3],
                                 class_address=cls.address) for i in range(6)}
    summary = adapter.ApplySummary()
    adapter.apply_bindings(view, md, bindings, adapter.ApplyOptions(), summary)
    assert built == [cls.address] and summary.functions_typed == 6


# --------------------------------------------------------------------------- method references


def test_method_refs_describe_a_function_by_its_full_method():
    builder = ImageBuilder()
    builder.add_class(FClass("C", signals=[FMethod("valueChanged", params=[("int", "v")]),
                                           FMethod("valueChanged", cloned=True)],
                             slots=[FMethod("onValue", params=[("int", "v")])]), 12)
    md = analyze_image(builder.image())
    cls = md.classes[0]
    signal, clone, slot = cls.moc.methods
    assert clone.cloned and not signal.cloned
    for address in (cls.address, None):
        key = address if address is not None else "C"
        bindings = {0x5000: Binding(0x5000, "C", "signal", "valueChanged", "high", "activate", signal,
                                    class_address=address),
                    0x6000: Binding(0x6000, "C", "slot", "onValue", "medium", "case 2", slot, class_address=address)}
        functions = adapter.method_functions(bindings, md)
        assert functions == {(key, 0): 0x5000, (key, 1): 0x5000, (key, 2): 0x6000}
        refs = adapter.method_refs(md, functions)
        assert refs[0x5000] == MethodRef("C", 0, "signal", "valueChanged(int)")  # the method, not its clone
        assert refs[0x5000].class_address == address
        [edge] = pair_address_uses([AddressUse(0x9000, 0x9010, 0x5000), AddressUse(0x9000, 0x9018, 0x6000)], refs)
        assert edge.describe() == "connect (pointer to member): C::valueChanged(int) -> C::onValue(int)"
    assert adapter.method_refs(md, {("C", 1): 0x5000, ("C", 0): 0x5000})[0x5000].index == 0  # in any order
    assert adapter.method_refs(md, {("C", 1): 0x7000})[0x7000].signature == "valueChanged()"  # a clone alone


# --------------------------------------------------------------------------- comments and types


def test_remove_comments_leaves_comments_without_plugin_lines_untouched():
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func = view.add_fake_function(code[0])
    mention = "check the [qt-meta] output\r\nsecond line"
    view.set_comment_at(counter.record, mention)
    func.set_comment_at(code[0], "line1\r\nline2\u2028x\n[qt-meta] emit x\n")
    func.set_comment_at(code[0] + 4, "  [qt-meta] indented: user text\n")
    written = []
    original = view.set_comment_at

    def recording(addr, text):
        written.append(addr)
        original(addr, text)

    view.set_comment_at = recording
    assert adapter.remove_comments(view) == 1
    assert written == [] and view.comments[counter.record] == mention
    assert func.comments[code[0]] == "line1\r\nline2\u2028x\n"
    assert func.comments[code[0] + 4] == "  [qt-meta] indented: user text\n"


def test_unparsable_moc_types_leave_the_labels_and_comments():
    view = view_from_fixture(load("qt693-elf-x86_64"))
    inputs, md = analyzed(view)

    def refuse(source, options=None, include_dirs=None, import_dependencies=True):
        raise SyntaxError("no platform to parse types for")

    view.parse_types_from_string = refuse
    summary = adapter.apply_metadata(view, md, adapter.ApplyOptions())
    counter = md.find("Counter")
    assert summary.errors >= 1 and not summary.cancelled and not summary.reverted and view.reverted == 0
    assert summary.types_defined == 0 and summary.helper_types == []
    assert view.get_symbol_at(counter.address).name == "Counter::staticMetaObject"
    assert "Q_OBJECT Counter" in view.get_comment_at(counter.address)
    assert view.get_function_at(counter.static_metacall).name == "Counter::qt_static_metacall"
    assert view.get_data_var_at(counter.address) is None  # the meta object stays untyped
    assert any("could not parse the moc types" in t for _l, t, _g in bn.LOG)
    stored = view.query_metadata(adapter.METADATA_KEY)
    assert stored["classes"] == 6 and stored["types_defined"] == []
