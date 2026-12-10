"""Fake Binary Ninja views built from the byte fixtures and the synthetic images, plus IL helpers."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import binaryninja as bn

from qt_meta.core.memory import MemoryImage
from qt_meta.core.symbols import EXTERNAL, IMPORT_FUNCTION, IMPORT_SLOT, Symbol

from mocgen import FClass, FMethod, ImageBuilder, sample_class
from qtfixtures import Fixture

_KINDS = {EXTERNAL: bn.SymbolType.ExternalSymbol, IMPORT_SLOT: bn.SymbolType.ImportAddressSymbol,
          IMPORT_FUNCTION: bn.SymbolType.ImportedFunctionSymbol}
Op = bn.HighLevelILOperation


def view_from_image(image: MemoryImage, symbols: Iterable[Symbol] = (), *, view_type: str = "ELF",
                    arch: Optional[str] = None, platform: Optional[str] = "linux-x86_64",
                    filename: str = "/samples/app") -> bn.BinaryView:
    """A view whose segments and sections are the image's regions (as a loader would map them)."""
    lo = image.start
    hi = image.end
    data = bytearray(hi - lo)
    segments = []
    sections = []
    for region in image.regions:
        data[region.start - lo:region.end - lo] = region.data
        flags = bn.SegmentFlag.SegmentReadable
        if region.writable:
            flags |= bn.SegmentFlag.SegmentWritable
        if region.executable:
            flags |= bn.SegmentFlag.SegmentExecutable
        segments.append(bn.Segment(region.start, len(region.data), flags))
        if region.name in ("extern", ".extern"):
            semantics = bn.SectionSemantics.ExternalSectionSemantics
        elif region.executable:
            semantics = bn.SectionSemantics.ReadOnlyCodeSectionSemantics
        elif region.writable:
            semantics = bn.SectionSemantics.ReadWriteDataSectionSemantics
        else:
            semantics = bn.SectionSemantics.ReadOnlyDataSectionSemantics
        sections.append(bn.Section(region.name or f"seg_{region.start:x}", region.start, len(region.data), semantics))
    endian = bn.Endianness.BigEndian if image.big_endian else bn.Endianness.LittleEndian
    arch_obj = bn.Architecture(arch or ("x86_64" if image.ptrsize == 8 else "x86"), image.ptrsize, endian)
    plat = bn.Platform(platform, arch_obj) if platform else None
    view = bn.BinaryView(bytes(data), start=lo, arch=arch_obj, platform=plat, segments=segments, sections=sections,
                         view_type=view_type, filename=filename)
    for symbol in symbols:
        view.define_auto_symbol(bn.CoreSymbol(_KINDS.get(symbol.kind, bn.SymbolType.DataSymbol), symbol.address,
                                              symbol.name))
    return view


def synthetic_view(revision: int = 12):
    """A view with Counter and Display, QMetaObject::activate, a SIGNAL()/SLOT() string pair and 8 code blocks.

    Returns ``(view, builder, counter, display, activate, signal string, slot string, code addresses)``.
    """
    builder = ImageBuilder()
    base = builder.extern("_ZN7QObject16staticMetaObjectE")
    counter = builder.add_class(sample_class(), revision, superdata=base)
    display = builder.add_class(FClass("Display", slots=[FMethod("show", params=[("int", "v")])]), revision,
                                superdata=base)
    activate = builder.extern("_ZN11QMetaObject8activateEP7QObjectPKS_iPPv")
    strings = builder.rodata_base + len(builder.rodata)
    builder.rodata += b"\x002valueChanged(int)\0main.cpp:3\0" + b"1show(int)\0"
    code = [builder.code(b"\x90" * 64) for _ in range(8)]
    view = view_from_image(builder.image(), builder.symbols)
    return view, builder, counter, display, activate, strings + 1, strings + 1 + 30, code


def view_from_fixture(fx: Fixture, *, with_truth: bool = False) -> bn.BinaryView:
    platform = ("windows-" if fx.windows else "linux-") + (fx.arch or "s390x")
    symbols: List[Symbol] = list(fx.symbols())
    view = view_from_image(fx.image(), symbols, view_type=fx.format, arch=fx.arch or "s390x", platform=platform,
                           filename=f"/samples/{fx.name}")
    if with_truth:
        for name, addr in fx.truth.items():
            if view.get_symbol_at(addr) is None:
                view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.DataSymbol, addr, name))
    return view


# --------------------------------------------------------------------------- HLIL builders


def node(op: Op, address: int = 0, **operands) -> bn.FakeHLILInstruction:
    return bn.FakeHLILInstruction(op, [(name, value, "") for name, value in operands.items()], address)


def var(v) -> bn.FakeHLILInstruction:
    return node(Op.HLIL_VAR, var=v)


def const(value: int) -> bn.FakeHLILInstruction:
    return node(Op.HLIL_CONST, constant=value)


def const_ptr(value: int) -> bn.FakeHLILInstruction:
    return node(Op.HLIL_CONST_PTR, constant=value)


def eq(left, right, negate: bool = False) -> bn.FakeHLILInstruction:
    return node(Op.HLIL_CMP_NE if negate else Op.HLIL_CMP_E, left=left, right=right)


def call(target: int, *params, tail: bool = False, imported: bool = False) -> bn.FakeHLILInstruction:
    dest = node(Op.HLIL_IMPORT, constant=target) if imported else const_ptr(target)
    return node(Op.HLIL_TAILCALL if tail else Op.HLIL_CALL, dest=dest, params=list(params))


def block(*statements) -> bn.FakeHLILInstruction:
    return node(Op.HLIL_BLOCK, body=list(statements))


def if_(condition, true, false=None) -> bn.FakeHLILInstruction:
    return node(Op.HLIL_IF, condition=condition, true=true, false=false or node(Op.HLIL_NOP))


def switch(condition, cases: Sequence[Tuple[Sequence[int], object]], default=None) -> bn.FakeHLILInstruction:
    items = [node(Op.HLIL_CASE, values=[const(v) for v in values], body=body) for values, body in cases]
    return node(Op.HLIL_SWITCH, condition=condition, default=default or node(Op.HLIL_NOP), cases=items)


def metacall_function(view: bn.BinaryView, address: int) -> Tuple[bn.Function, List[bn.Variable]]:
    """A ``qt_static_metacall`` function with its four parameter variables."""
    func = view.get_function_at(address) or view.add_fake_function(address)
    params = [bn.Variable(func, 1, index, index) for index in range(4)]
    func.params = params
    return func, params


def set_activate(view: bn.BinaryView, func_start: int, site: int, target: int, meta: int, index: int,
                 blocks: int = 1) -> bn.Function:
    """A call of QMetaObject::activate (``target``) at ``site`` with constant arguments."""
    func = view.get_function_at(func_start) or view.add_fake_function(func_start)
    func.blocks = [(func_start + 0x10 * i, func_start + 0x10 * (i + 1)) for i in range(blocks)]
    func.parameters[(site, 1)] = bn.RegisterValue(meta, 0, bn.RegisterValueType.ConstantPointerValue)
    func.parameters[(site, 2)] = bn.RegisterValue(index, 0, bn.RegisterValueType.ConstantValue)
    view.add_code_ref(site, target, func_start)
    view.callees[site] = [target]
    return func


def symbol_address(view: bn.BinaryView, fragment: str) -> Optional[int]:
    for symbol in view.get_symbols():
        if fragment in symbol.raw_name:
            return symbol.address
    return None


def text_of(types: Dict, name: str) -> str:
    return str(types.get(name))
