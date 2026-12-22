"""Binary Ninja glue: turn a view into core inputs, collect IL evidence and write the results back."""

from __future__ import annotations

import dataclasses
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

import binaryninja as bn

from .core.cgen import data_spans, type_source
from .core.connect import MAX_CANDIDATES, AddressUse, ConnectEdge, MethodRef, StringUse
from .core.errors import AnalysisCancelled
from .core.memory import MemoryImage, Region
from .core.metacall import (Abi, ActivateCall, Binding, DispatchCase, EmitNote, class_enum_types, enum_type_map,
                            method_prototype, static_metacall_prototype)
from .core.metaobject import Layout
from .core.model import EXTERNAL, INTERNAL, MAX_NAME_CHARS, NONE, RUNTIME, QtClass, QtMetadata, clip_name
from .core.recover import AnalysisOptions, layouts_for_format
from .core.report import (MAX_SUMMARY_META_OBJECTS, class_comment, has_plugin_lines, merge_comment,
                          metadata_summary, strip_comment)
from .core.resolve import Resolver
from .core.signatures import SignalSlotString, find_signal_slot_strings
from .core.strings import QT5
from .core.symbols import (DATA, EXTERNAL as SYM_EXTERNAL, FUNCTION, IMPORT_FUNCTION, IMPORT_SLOT, ITANIUM, Symbol,
                           SymbolTable, is_activate_symbol, mangling_scheme, meta_class_from_symbol)

__all__ = [
    "ApplyOptions", "ApplySummary", "LEGACY_KEY", "LOGGER_NAME", "METADATA_KEY", "STATE_KEY", "STATE_VERSION",
    "ViewInputs", "activate_calls", "address_uses",
    "apply_bindings", "apply_connections", "apply_metadata", "arch_name", "define_qt_types", "dispatch_cases",
    "image_from_view", "is_default_name", "is_internal_function", "is_windows", "log", "method_functions",
    "method_refs", "remove_comments", "resolve_runtime_links", "scan_ranges", "show_message", "show_report",
    "string_uses", "ui_enabled", "view_abi", "view_arch", "view_format", "view_inputs", "view_state_found",
    "view_symbols",
]

LOGGER_NAME = "Qt Metadata Recovery"
#: The per-view state: a summary of the last recovery and the types the plugin defined.
STATE_KEY = "qt_meta.state"
STATE_VERSION = 1
#: Where the first release stored the state, unversioned (read as version 0 when the state key is absent).
LEGACY_KEY = "qt_meta"
METADATA_KEY = STATE_KEY
MAX_IMAGE_BYTES = 1 << 31
#: Bytes read from the view at a time (cancellation is checked between the reads of a large segment).
READ_CHUNK = 1 << 26
#: Symbols read between two cancellation checks.
POLL_SYMBOLS = 4096
MAX_LOGGED_ERRORS = 20
#: Instructions before a store that may load the value stored (dynamic initializers).
STORE_WINDOW = 4

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]

_CODE_SECTIONS = (".text", "__text", ".plt", ".plt.got", ".plt.sec", "__stubs", "__stub_helper", ".init", ".fini",
                  "CODE", ".got", ".got.plt", "__got", "__la_symbol_ptr", "__nl_symbol_ptr", ".idata", ".edata",
                  ".pdata", ".xdata", ".eh_frame", ".eh_frame_hdr", ".gcc_except_table", ".dynsym", ".dynstr",
                  ".rela.dyn", ".rela.plt", ".rel.dyn", ".rel.plt", ".gnu.hash", ".hash", ".symtab", ".strtab")


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


def _check_cancel(cancelled: Cancelled) -> None:
    if cancelled is not None and cancelled():
        raise AnalysisCancelled("cancelled")


# --------------------------------------------------------------------------- view -> core inputs


def view_arch(bv) -> Tuple[int, bool]:
    """``(pointer size, big endian)`` of the view (8 / little endian when unknown)."""
    size = getattr(bv, "address_size", None)
    if size not in (4, 8):
        size = getattr(getattr(bv, "arch", None), "address_size", None)
    if size not in (4, 8):
        size = 8
    return int(size), getattr(bv, "endianness", None) == bn.Endianness.BigEndian


def arch_name(bv) -> Optional[str]:
    """``x86_64``, ``x86`` or ``aarch64`` for the getter decoder (``None`` for other architectures)."""
    name = str(getattr(getattr(bv, "arch", None), "name", "") or "").lower()
    if name in ("x86_64", "x86", "aarch64"):
        return name
    if name in ("arm64", "arm64e"):
        return "aarch64"
    return None


def view_format(bv) -> str:
    """The binary format of ``bv`` (the parent view's type when ``bv`` is the analysis view)."""
    for view in (bv, getattr(bv, "parent_view", None)):
        name = str(getattr(view, "view_type", "") or "")
        if name and name.lower() != "raw":
            return name
    return str(getattr(bv, "view_type", "") or "")


def is_windows(bv) -> bool:
    platform = str(getattr(getattr(bv, "platform", None), "name", "") or "").lower()
    return view_format(bv).lower() in ("pe", "coff") or platform.startswith("windows")


def view_abi(bv, symbols: Optional[SymbolTable] = None) -> Abi:
    """The C++ ABI of ``bv``: a Windows binary is MSVC unless its symbols use Itanium mangling (MinGW)."""
    ptrsize, _big = view_arch(bv)
    windows = is_windows(bv)
    scheme = mangling_scheme(symbol.name for symbol in symbols) if symbols is not None else None
    arch = arch_name(bv)
    return Abi(ptrsize=ptrsize, msvc=windows and scheme != ITANIUM, thiscall=windows and ptrsize == 4 and arch == "x86",
               long_size=4 if windows or ptrsize == 4 else 8, indirect_result_register=arch == "aarch64")


def _read(bv, start: int, length: int, cancelled: Cancelled) -> bytes:
    """``length`` bytes at ``start``, read :data:`READ_CHUNK` bytes at a time (polling ``cancelled`` between reads).

    A short read ends the bytes, as one read of the whole range would.
    """
    if length <= READ_CHUNK:
        return bytes(bv.read(start, length) or b"")
    parts: List[bytes] = []
    for offset in range(0, length, READ_CHUNK):
        _check_cancel(cancelled)
        wanted = min(READ_CHUNK, length - offset)
        part = bytes(bv.read(start + offset, wanted) or b"")
        parts.append(part)
        if len(part) < wanted:
            break
    return b"".join(parts)


def image_from_view(bv, max_bytes: int = MAX_IMAGE_BYTES, *, cancelled: Cancelled = None,
                    progress: Progress = None, notes: Optional[List[str]] = None) -> MemoryImage:
    """Read every segment of ``bv`` (the whole view when it has none) into a :class:`MemoryImage`.

    Only the file-backed start of a segment is read (its ``data_length``): the
    zero-filled tail of a ``.bss``-like segment holds no moc tables, records or
    pointer slots, and reading it could make a tiny file cost gigabytes.
    ``cancelled`` is polled before each segment and between the chunks of a
    large one (raising :class:`AnalysisCancelled`); ``progress`` gets a line per segment.  A segment
    left out because the view is larger than ``max_bytes`` is logged and noted in ``notes``.
    """
    ptrsize, big_endian = view_arch(bv)
    regions: List[Region] = []
    total = 0
    segments = list(getattr(bv, "segments", None) or [])
    spans = [(s.start, s.end, bool(getattr(s, "readable", True)), bool(getattr(s, "writable", False)),
              bool(getattr(s, "executable", False)), getattr(s, "data_length", None)) for s in segments]
    if not spans:
        spans = [(bv.start, bv.end, True, True, False, None)]
    for number, (start, end, readable, writable, executable, backed) in enumerate(spans):
        _check_cancel(cancelled)
        if progress is not None:
            progress(f"Reading the view (segment {number + 1}/{len(spans)})")
        length = end - start
        if isinstance(backed, int) and not isinstance(backed, bool) and 0 <= backed < length:
            length = backed
        if length <= 0 or not readable:
            continue
        if total + length > max_bytes:
            log("warn", f"view is larger than {max_bytes:#x} bytes; the segment at {start:#x} is not searched")
            if notes is not None:
                notes.append(f"the view is larger than {max_bytes:#x} bytes; the segment at {start:#x} "
                             f"({length:#x} bytes) was not searched")
            continue
        data = _read(bv, start, length, cancelled)
        total += len(data)
        regions.append(Region(start, data, "", readable, writable, executable))
    return MemoryImage(regions, ptrsize=ptrsize, big_endian=big_endian)


def scan_ranges(bv) -> Optional[List[Tuple[int, int]]]:
    """The data sections to search for data arrays (``None``: no section information, search everything)."""
    sections = dict(getattr(bv, "sections", None) or {})
    if not sections:
        return None
    out = []
    for name, section in sections.items():
        semantics = getattr(section, "semantics", None)
        if semantics in (bn.SectionSemantics.ReadOnlyCodeSectionSemantics,
                         bn.SectionSemantics.ExternalSectionSemantics):
            continue
        if str(name) in _CODE_SECTIONS or str(name).lower() in ("extern", ".extern"):
            continue
        out.append((section.start, section.end))
    return out or None


_SYMBOL_KINDS = {
    "ImportAddressSymbol": IMPORT_SLOT,
    "ImportedFunctionSymbol": IMPORT_FUNCTION,
    "ExternalSymbol": SYM_EXTERNAL,
    "ImportedDataSymbol": SYM_EXTERNAL,
    "DataSymbol": DATA,
    "FunctionSymbol": FUNCTION,
    "LibraryFunctionSymbol": FUNCTION,
}


def _all_symbols(bv) -> Iterator:
    getter = getattr(bv, "get_symbols", None)
    if callable(getter):
        try:
            yield from getter()
            return
        except Exception as exc:  # an API difference: fall back to the name dictionary
            log("debug", f"get_symbols failed: {exc}")
    for symbols in dict(getattr(bv, "symbols", None) or {}).values():
        yield from (symbols if isinstance(symbols, list) else [symbols])


def view_symbols(bv, *, cancelled: Cancelled = None, progress: Progress = None) -> Tuple[SymbolTable, List[int]]:
    """The symbols that name meta objects, and the addresses of ``QMetaObject::activate``.

    ``cancelled`` is polled every :data:`POLL_SYMBOLS` symbols (raising
    :class:`AnalysisCancelled`), and ``progress`` gets the count read so far.
    """
    wanted: List[Symbol] = []
    activate: List[int] = []
    for count, symbol in enumerate(_all_symbols(bv)):
        if not count % POLL_SYMBOLS:
            _check_cancel(cancelled)
            if progress is not None and count:
                progress(f"Reading symbols ({count})")
        kind = _SYMBOL_KINDS.get(getattr(getattr(symbol, "type", None), "name", ""), DATA)
        names = {str(getattr(symbol, attr, "") or "") for attr in ("raw_name", "full_name", "name")}
        address = getattr(symbol, "address", None)
        if not isinstance(address, int):
            continue
        for name in names:
            if not name:
                continue
            if "staticMetaObject" in name and meta_class_from_symbol(name) is not None:
                wanted.append(Symbol(address, name, kind))
            elif is_activate_symbol(name) and address not in activate:
                activate.append(address)
    return SymbolTable(wanted), activate


@dataclass
class ViewInputs:
    image: MemoryImage
    symbols: SymbolTable
    scan_ranges: Optional[List[Tuple[int, int]]]
    options: AnalysisOptions
    arch: Optional[str]
    activate: List[int] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)  # what reading the view left out


def view_inputs(bv, *, scan: bool = True, max_classes: int = 50_000, cancelled: Cancelled = None,
                progress: Progress = None) -> ViewInputs:
    """The core inputs of ``bv`` (``cancelled`` and ``progress``: see :func:`image_from_view` and :func:`view_symbols`)."""
    notes: List[str] = []
    image = image_from_view(bv, cancelled=cancelled, progress=progress, notes=notes)
    symbols, activate = view_symbols(bv, cancelled=cancelled, progress=progress)
    options = AnalysisOptions(scan=scan, layouts=layouts_for_format(view_format(bv)), max_classes=max_classes,
                              runtime_links=is_windows(bv))
    return ViewInputs(image, symbols, scan_ranges(bv), options, arch_name(bv), activate, notes)


# --------------------------------------------------------------------------- IL evidence


def _value(register_value) -> Optional[int]:
    kind = getattr(getattr(register_value, "type", None), "name", "")
    if kind in ("ConstantValue", "ConstantPointerValue", "ImportedAddressValue", "ExternalPointerValue"):
        value = getattr(register_value, "value", None)
        return value if isinstance(value, int) else None
    return None


def _blocks(func) -> int:
    try:
        return len(func.basic_blocks)
    except Exception:  # an API without basic blocks: treat the function as small
        return 1


def activate_calls(bv, targets: Iterable[int], *, progress: Progress = None,
                   cancelled: Cancelled = None) -> List[ActivateCall]:
    """Every call of ``QMetaObject::activate`` whose meta object and signal index are constants."""
    out: List[ActivateCall] = []
    seen: Set[int] = set()
    for target in targets:
        for count, ref in enumerate(bv.get_code_refs(target)):
            if not count % 512:
                _check_cancel(cancelled)
            func = getattr(ref, "function", None)
            if func is None or ref.address in seen:
                continue
            seen.add(ref.address)
            try:
                meta = _value(func.get_parameter_at(ref.address, None, 1))
                index = _value(func.get_parameter_at(ref.address, None, 2))
            except Exception as exc:
                log("debug", f"no parameters at {ref.address:#x}: {exc}")
                continue
            if meta is None or index is None:
                continue
            out.append(ActivateCall(func.start, ref.address, meta, index, _blocks(func)))
    if progress is not None:
        progress(f"Found {len(out)} QMetaObject::activate calls")
    return out


def _is_il(value) -> bool:
    """An IL instruction (checked on the class, so a broken instruction's ``operation`` is not evaluated)."""
    return hasattr(type(value), "operation")


def _children(instr) -> Iterator:
    try:
        operands = list(getattr(instr, "detailed_operands", ()) or ())
    except Exception:  # an instruction the core cannot describe has no usable operands
        return
    for _name, value, _kind in operands:
        if isinstance(value, list):
            yield from (item for item in value if _is_il(item))
        elif _is_il(value):
            yield value


def _op(instr) -> str:
    try:
        return instr.operation.name
    except Exception:  # an expression the core refuses to describe
        return ""


def _strip_casts(instr):
    while _op(instr) in ("HLIL_ZX", "HLIL_SX", "HLIL_LOW_PART"):
        instr = instr.src
    return instr


def _is_var(instr, names) -> bool:
    """``instr`` (casts aside) reads one of the variables ``names``."""
    instr = _strip_casts(instr)
    return bool(names) and _op(instr) == "HLIL_VAR" and getattr(instr, "var", None) in names


#: HLIL instructions one ``qt_static_metacall`` walk visits at most, over all its passes.
MAX_DISPATCH_NODES = 300_000
#: Of those, the instructions the search for copies of ``_c`` and ``_id`` visits at most.
MAX_COPY_NODES = 100_000
#: Instructions an IL walk visits between two cancellation checks.
POLL_NODES = 4096


class _Walk:
    """The instructions one IL walk may still visit (its passes share them), polling cancellation as it goes."""

    def __init__(self, limit: int, cancelled: Cancelled = None) -> None:
        self.left = limit
        self.visited = 0
        self.cancelled = cancelled
        #: True once an instruction was left unread because the limit was reached.
        self.stopped = False

    def step(self) -> bool:
        """Count one instruction; False once the walk visited its limit (:class:`AnalysisCancelled` when cancelled)."""
        if self.left <= 0:
            self.stopped = True
            return False
        self.left -= 1
        self.visited += 1
        if not self.visited % POLL_NODES:
            _check_cancel(self.cancelled)
        return True


def _assignments(root, walk: _Walk, limit: int = MAX_COPY_NODES) -> List[Tuple[object, object]]:
    """``(variable, value)`` of the assignments under ``root`` (at most ``limit`` instructions visited)."""
    assignments: List[Tuple[object, object]] = []
    stack = [root]
    seen = 0
    while stack and seen < limit and walk.step():
        instr = stack.pop()
        seen += 1
        op = _op(instr)
        if op == "HLIL_VAR_INIT":
            assignments.append((getattr(instr, "dest", None), getattr(instr, "src", None)))
        elif op == "HLIL_ASSIGN" and _op(getattr(instr, "dest", None)) == "HLIL_VAR":
            assignments.append((instr.dest.var, getattr(instr, "src", None)))
        stack.extend(_children(instr))
    return assignments


def _copies(root, var, assignments: Optional[Sequence[Tuple[object, object]]] = None) -> List:
    """``var`` and the variables HLIL copies it into (``x = var``, ``int32_t y = x``), at most 16.

    ``assignments`` (from :func:`_assignments`) saves a walk when several variables are followed.
    """
    names = [var] if var is not None else []
    if not names:
        return names
    if assignments is None:
        assignments = _assignments(root, _Walk(MAX_COPY_NODES))
    changed = True
    while changed and len(names) < 16:
        changed = False
        for dest, src in assignments:
            if dest is not None and dest not in names and src is not None and _is_var(src, names):
                names.append(dest)
                changed = True
    return names


def _constant(instr) -> Optional[int]:
    instr = _strip_casts(instr)
    if _op(instr) in ("HLIL_CONST", "HLIL_CONST_PTR"):
        value = getattr(instr, "constant", None)
        return value if isinstance(value, int) else None
    return None


def _compare(cond, names) -> Optional[Tuple[int, bool]]:
    """``(k, equal)`` when ``cond`` is ``var == k`` (``equal``) or ``var != k`` for a variable in ``names``."""
    op = _op(cond)
    if op not in ("HLIL_CMP_E", "HLIL_CMP_NE"):
        return None
    for a, b in ((cond.left, cond.right), (cond.right, cond.left)):
        if _is_var(a, names):
            k = _constant(b)
            if k is not None:
                return k, op == "HLIL_CMP_E"
    return None


def _call_params(call) -> List:
    try:
        return list(getattr(call, "params", None) or [])
    except Exception:  # a call the core cannot describe
        return []


def _constant_arguments(call) -> bool:
    """The call passes only constants (``operator new(0x18)``): not a method call, which passes ``this``."""
    params = _call_params(call)
    return bool(params) and all(_constant(param) is not None for param in params)


def _callees(body, is_internal: Callable[[int], bool], walk: Optional[_Walk] = None) -> Tuple[int, ...]:
    """The functions of the binary that ``body`` calls, in order (``walk`` bounds the instructions visited)."""
    walk = walk if walk is not None else _Walk(MAX_DISPATCH_NODES)
    out: List[int] = []
    stack = [body]
    while stack and walk.step():
        instr = stack.pop()
        if _op(instr) in ("HLIL_CALL", "HLIL_TAILCALL"):
            dest = getattr(instr, "dest", None)
            if _op(dest) == "HLIL_CONST_PTR" and isinstance(dest.constant, int) and is_internal(dest.constant) and \
                    dest.constant not in out and not _constant_arguments(instr):
                out.append(dest.constant)
        stack.extend(reversed(list(_children(instr))))
    return tuple(out)


def dispatch_cases(func, is_internal: Callable[[int], bool], *, cancelled: Cancelled = None,
                   notes: Optional[List[str]] = None) -> List[DispatchCase]:
    """The switch cases of a ``qt_static_metacall`` (from its High Level IL).

    ``_c`` and ``_id`` are the second and third parameters (or variables
    HLIL copied them into); a case is a ``switch (_id)`` case or an
    ``if (_id == k)`` branch, and its call is the value ``_c`` was compared
    with on the way there (``None`` when unknown).  The passes over the IL
    share one allowance of :data:`MAX_DISPATCH_NODES` instructions, and
    ``cancelled`` is polled every :data:`POLL_NODES` of them (raising
    :class:`AnalysisCancelled`).  A walk cut short is logged and noted in ``notes``.
    """
    hlil = getattr(func, "hlil", None)
    root = getattr(hlil, "root", None) if hlil is not None else None
    if root is None:
        return []
    walk = _Walk(MAX_DISPATCH_NODES, cancelled)
    params = list(getattr(func, "parameter_vars", None) or [])
    c_param = params[1] if len(params) > 1 else None
    id_param = params[2] if len(params) > 2 else None
    assignments = _assignments(root, walk) if c_param is not None or id_param is not None else []
    c_var = _copies(root, c_param, assignments)
    id_var = _copies(root, id_param, assignments)
    cases: List[DispatchCase] = []
    stack: List[Tuple[object, Optional[int], int]] = [(root, None, 0)]
    while stack and walk.step():
        instr, call, depth = stack.pop()
        if depth > 256:
            continue
        op = _op(instr)
        work: List[Tuple[object, Optional[int]]] = []
        on_c = _compare(instr.condition, c_var) if op == "HLIL_IF" else None
        on_id = _compare(instr.condition, id_var) if op == "HLIL_IF" and on_c is None else None
        if on_c is not None:
            k, equal = on_c
            work = [(instr.true, k if equal else None), (instr.false, None if equal else k)]
        elif on_id is not None:
            k, equal = on_id
            taken, other = (instr.true, instr.false) if equal else (instr.false, instr.true)
            cases.append(DispatchCase(call, k, _callees(taken, is_internal, walk)))
            work = [(other, call)]
        elif op == "HLIL_SWITCH" and _is_var(instr.condition, c_var):
            work = [(case.body, _constant(value)) for case in instr.cases for value in case.values]
        elif op == "HLIL_SWITCH" and _is_var(instr.condition, id_var):
            for case in instr.cases:
                if walk.left <= 0:
                    walk.stopped = True
                    break  # the cases after the allowance are not read (nor listed without their calls)
                callees = _callees(case.body, is_internal, walk)
                cases.extend(DispatchCase(call, k, callees) for k in map(_constant, case.values) if k is not None)
        else:
            work = [(child, call) for child in _children(instr)]
        stack.extend((item, value, depth + 1) for item, value in reversed(work))
    if walk.stopped:
        start = getattr(func, "start", None)
        where = f" at {start:#x}" if isinstance(start, int) else ""
        text = (f"qt_static_metacall{where}: the walk stopped after {MAX_DISPATCH_NODES} IL instructions; "
                "the methods of the cases after that point are not named")
        log("warn", text)
        if notes is not None:
            notes.append(text)
    return cases


#: HLIL instructions visited per function when looking for the calls SIGNAL()/SLOT() strings go to.
MAX_HLIL_NODES = 200_000


def _string_arguments(func, wanted: Set[int], references: int,
                      notes: Optional[List[str]] = None) -> List[Tuple[int, int, int]]:
    """``(call address, parameter index, string address)`` of every string in ``wanted`` that a call in the HLIL
    of ``func`` takes as an argument (empty when the function has no IL).

    The walk visits the statements in order and stops once it has found as
    many string arguments as the function has string ``references``.  A walk
    that stops at :data:`MAX_HLIL_NODES` before finding them all is logged
    and noted in ``notes`` (the strings it did not reach are paired by position).
    """
    try:
        hlil = func.hlil
        root = hlil.root if hlil is not None else None
    except Exception:  # no IL for this function (analysis skipped it, or the core refused)
        return []
    out: List[Tuple[int, int, int]] = []
    stack = [root] if root is not None else []
    seen = 0
    while stack and seen < MAX_HLIL_NODES and len(out) < references:
        instr = stack.pop()
        seen += 1
        if _op(instr) in ("HLIL_CALL", "HLIL_TAILCALL"):
            site = getattr(instr, "address", None)
            for position, param in enumerate(_call_params(instr)):
                value = _constant(param)
                if value in wanted and isinstance(site, int):
                    out.append((site, position, value))
        stack.extend(reversed(list(_children(instr))))
    if stack and seen >= MAX_HLIL_NODES and len(out) < references:
        start = getattr(func, "start", None)
        where = f" at {start:#x}" if isinstance(start, int) else ""
        text = (f"the function{where}: the search for SIGNAL()/SLOT() call arguments stopped after "
                f"{MAX_HLIL_NODES} IL instructions; at least {references - len(out)} string references there are "
                "paired by position")
        log("warn", text)
        if notes is not None:
            notes.append(text)
    return out


def _nearest_reference(found: Sequence[Tuple[int, int]], taken: Set[int], target: int, call: int) -> Optional[int]:
    """The index in ``found`` (``(site, string)`` in site order) of the free reference to ``target`` closest
    before ``call``, else the first one after it."""
    best = None
    for index, (site, address) in enumerate(found):
        if index in taken or address != target:
            continue
        if site <= call or best is None:
            best = index
        if site > call:
            break
    if best is not None:
        taken.add(best)
    return best


def string_uses(bv, image: MemoryImage, ranges: Optional[Sequence[Tuple[int, int]]] = None, *,
                cancelled: Cancelled = None,
                notes: Optional[List[str]] = None) -> Tuple[List[SignalSlotString], List[StringUse]]:
    """The SIGNAL()/SLOT() strings of the view and the instructions that reference them.

    A string the HLIL passes to a call carries that call and its argument
    position, so the core pairs the strings of one ``connect`` exactly
    whatever order the compiler loaded them in; the other references are
    paired by position.  The search's limit notes are logged and added to ``notes``.
    """
    found_notes: List[str] = []
    strings = find_signal_slot_strings(image, ranges, should_cancel=cancelled, notes=found_notes)
    for note in found_notes:
        log("warn", note)
    if notes is not None:
        notes.extend(found_notes)
    by_address = {string.address: string for string in strings}
    refs: Dict[int, List[Tuple[int, int]]] = {}
    functions: Dict[int, object] = {}
    for string in strings:
        _check_cancel(cancelled)
        for ref in bv.get_code_refs(string.address):
            func = getattr(ref, "function", None)
            if func is not None:
                refs.setdefault(func.start, []).append((ref.address, string.address))
                functions[func.start] = func
    uses: List[StringUse] = []
    for start, found in refs.items():
        _check_cancel(cancelled)
        found.sort()
        taken: Set[int] = set()
        # only a function with a SIGNAL() string and another string can hold a connection worth the IL walk
        pairable = len(found) > 1 and any(by_address[a].code == "2" for _s, a in found)
        arguments = (_string_arguments(functions[start], {a for _s, a in found}, len(found), notes)
                     if pairable else [])
        for call, position, target in sorted(arguments):
            index = _nearest_reference(found, taken, target, call)
            site = found[index][0] if index is not None else call
            uses.append(StringUse(start, site, by_address[target], call, position))
        uses.extend(StringUse(start, site, by_address[target]) for index, (site, target) in enumerate(found)
                    if index not in taken)
    return strings, uses


def address_uses(bv, targets: Iterable[int], *, cancelled: Cancelled = None) -> List[AddressUse]:
    """Instructions that take the address of a function in ``targets`` (calls to it are left out)."""
    out: List[AddressUse] = []
    for target in targets:
        _check_cancel(cancelled)
        for ref in bv.get_code_refs(target):
            func = getattr(ref, "function", None)
            if func is None:
                continue
            try:
                callees = bv.get_callees(ref.address, func)
            except Exception:  # treat an unknown instruction as a call (no evidence)
                callees = [target]
            if target in (callees or ()):
                continue
            out.append(AddressUse(func.start, ref.address, target))
    return out


def _previous_instructions(bv, func, address: int, count: int) -> List[int]:
    block = func.get_basic_block_at(address)
    if block is None:
        return [address]
    addrs = []
    pos = block.start
    while pos < address:
        addrs.append(pos)
        length = bv.get_instruction_length(pos)
        if not length:
            break
        pos += length
    return addrs[-count:] + [address]


def resolve_runtime_links(bv, md: QtMetadata, resolver: Resolver, *, cancelled: Cancelled = None) -> QtMetadata:
    """Resolve superclass links written at run time from the code that stores them.

    Qt 5 on Windows (and Qt 5 gadgets elsewhere) fill the superclass pointer
    of a meta object in a dynamic initializer: ``mov rax, [import slot];
    mov [Class::staticMetaObject], rax``.  The value loaded near a store to
    the record is resolved like any other link.
    """
    updated = []
    changed = False
    for cls in md.classes:
        ref = cls.superclass
        if cls.layout is not Layout.QT5 or cls.record.superdata or ref.kind not in (RUNTIME, NONE):
            updated.append(cls)
            continue
        _check_cancel(cancelled)
        found = None
        for source in bv.get_code_refs(cls.address):
            func = getattr(source, "function", None)
            if func is None:
                continue
            try:
                llil = func.get_low_level_il_at(source.address)
                if llil is not None and _op(llil) not in ("LLIL_STORE", ""):
                    continue
                for addr in _previous_instructions(bv, func, source.address, STORE_WINDOW):
                    for const in func.get_constants_referenced_by(addr):
                        value = getattr(const, "value", None)
                        if not isinstance(value, int) or value == cls.address:
                            continue
                        candidate = resolver.pointer(value, "dynamic initializer")
                        if candidate.kind in (INTERNAL, EXTERNAL):
                            found = candidate
            except Exception as exc:
                log("debug", f"{cls.name}: could not read the code at {source.address:#x}: {exc}")
            if found is not None:
                break
        if found is not None:
            updated.append(dataclasses.replace(cls, superclass=found))
            changed = True
        else:
            updated.append(cls)
    return dataclasses.replace(md, classes=tuple(updated)) if changed else md


# --------------------------------------------------------------------------- core results -> BN


@dataclass(frozen=True)
class ApplyOptions:
    label_tables: bool = True
    type_tables: bool = True
    comment_classes: bool = True
    name_metacall: bool = True
    name_methods: bool = True
    type_methods: bool = True
    connect_refs: bool = True


@dataclass
class ApplySummary:
    symbols: int = 0
    names_kept: int = 0
    data_vars: int = 0
    data_vars_kept: int = 0
    types_defined: int = 0
    functions_created: int = 0
    functions_named: int = 0
    functions_typed: int = 0
    comments: int = 0
    code_refs: int = 0
    errors: int = 0
    cancelled: bool = False
    reverted: bool = False
    #: The names of the types this run defined (kept in the view's state as the plugin's own).
    helper_types: List[str] = field(default_factory=list)

    def rows(self) -> List[Tuple[str, str]]:
        rows = [("Symbols named", self.symbols), ("Existing names kept", self.names_kept),
                ("Data variables typed", self.data_vars), ("Data variables left as typed", self.data_vars_kept),
                ("Types defined", self.types_defined), ("Functions created", self.functions_created),
                ("Functions named", self.functions_named), ("Function types set", self.functions_typed),
                ("Comments", self.comments), ("Cross-references added", self.code_refs),
                (f"Errors (see the log; the first {MAX_LOGGED_ERRORS} are listed)", self.errors)]
        return [(label, str(value)) for label, value in rows]


class _UndoState:
    reverted = False


@contextmanager
def _undo_group(bv) -> Iterator[_UndoState]:
    """One undo step; an exception inside reverts every change made in it (where the API allows)."""
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        else:
            _commit(bv, token)
        raise
    _commit(bv, token)


def _commit(bv, token) -> None:
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


def _error(summary: ApplySummary, text: str) -> None:
    summary.errors += 1
    if summary.errors <= MAX_LOGGED_ERRORS:
        log("warn", text)
    elif summary.errors == MAX_LOGGED_ERRORS + 1:
        log("warn", f"more errors follow; only the first {MAX_LOGGED_ERRORS} are logged")


def is_default_name(name: str) -> bool:
    """A name analysis generated (``sub_401000``, ``data_4010``, ``j_sub_...``)."""
    for prefix in ("sub_", "j_sub_", "data_", "fcn_", "func_", "nullsub_", "unknown_"):
        if name.startswith(prefix) and all(c in "0123456789abcdefABCDEF_" for c in name[len(prefix):]):
            return True
    return False


def _name(bv, addr: int, name: str, symbol_type, summary: ApplySummary) -> bool:
    """Name ``addr`` unless a name that is not an analysis default is there; True when named."""
    current = bv.get_symbol_at(addr)
    if current is not None:
        if current.name == name:
            return False
        if not (getattr(current, "auto", False) and is_default_name(current.name)):
            summary.names_kept += 1
            return False
    bv.define_user_symbol(bn.Symbol(symbol_type, addr, name))
    return True


def _name_data(bv, addr: int, name: str, summary: ApplySummary) -> None:
    if _name(bv, addr, name, bn.SymbolType.DataSymbol, summary):
        summary.symbols += 1


def _set_comment(bv, addr: int, lines: Sequence[str], summary: ApplySummary, func=None) -> None:
    target = func if func is not None else bv
    existing = target.get_comment_at(addr) or ""
    merged = merge_comment(existing, lines)
    if merged != existing:
        target.set_comment_at(addr, merged)
        summary.comments += 1


class _Types:
    """Type objects for data variables, parsed once per run."""

    def __init__(self, bv) -> None:
        self.bv = bv
        self.cache: Dict[str, object] = {}

    def get(self, text: str):
        if text not in self.cache:
            try:
                self.cache[text], _name = self.bv.parse_type_string(text)
            except Exception:
                self.cache[text] = None
        return self.cache[text]

    def array(self, text: str, count: int):
        base = self.get(text)
        if base is None:
            return None
        if count == 1:
            return base
        try:
            return bn.Type.array(base, count)
        except Exception:
            return None


def define_qt_types(bv, md: QtMetadata, summary: ApplySummary) -> str:
    """Define the moc structures for the layout of ``md``; returns the meta-object type name used.

    A type of the same name that the plugin did not define (according to the
    view's stored state) is kept: ``QMetaObject`` falls back to
    ``QtMetaObject``, and an existing ``QByteArrayData``, ``QMetaObjectCall``
    or ``QtMoc*`` type is left as it is.  The forward declaration of
    ``QObject`` is never defined.  The names defined are recorded in
    ``summary.helper_types``.  When Binary Ninja cannot parse the types, the
    error is counted and logged and ``""`` is returned (nothing is typed).
    """
    if not md.classes:
        return ""
    cls = md.classes[0]
    name = "QMetaObject"
    existing = bv.get_type_by_name(name)
    state = _load_state(bv)
    ours = set(state["types_defined"]) | set(state["helper_types"])
    if existing is not None and name not in ours:
        name = "QtMetaObject"
    source = type_source(cls.layout, md.ptrsize, meta_object=name, qt_major=cls.qt_major)
    try:
        parsed = bv.parse_types_from_string(source)
    except Exception as exc:  # e.g. SyntaxError on a view without a platform: the labels and comments still apply
        _error(summary, f"could not parse the moc types: {exc}")
        summary.helper_types = []
        return ""  # no type of this run: the meta objects stay untyped and the stored type names are kept
    defined: List[str] = []
    for type_name, type_obj in dict(getattr(parsed, "types", None) or {}).items():
        text = str(type_name)
        if text == "QObject":
            continue
        if text != name and text not in ours and bv.get_type_by_name(text) is not None:
            log("info", f"kept the existing type {text}")
            continue
        try:
            bv.define_user_type(type_name, type_obj)
            summary.types_defined += 1
            defined.append(text)
        except Exception as exc:
            _error(summary, f"could not define the type {type_name}: {exc}")
    summary.helper_types = defined
    return name


def _define_var(bv, addr: int, type_obj, summary: ApplySummary) -> None:
    if type_obj is None:
        return
    try:
        existing = bv.get_data_var_at(addr)
        if existing is not None and not getattr(existing, "auto_discovered", True) and \
                str(existing.type) != str(type_obj):
            summary.data_vars_kept += 1
            return
        bv.define_user_data_var(addr, type_obj)
        summary.data_vars += 1
    except Exception as exc:
        _error(summary, f"could not type the data at {addr:#x}: {exc}")


def _label_class(bv, cls: QtClass, meta_type: str, types: _Types, options: ApplyOptions,
                 summary: ApplySummary) -> None:
    record = cls.record
    strings = cls.strings
    moc = cls.moc
    if options.label_tables:
        if len(cls.name) > MAX_NAME_CHARS:  # no real class name is this long; a clipped one could collide
            log("debug", f"the tables of the class {clip_name(cls.name, 64)} at {record.address:#x} are not named: "
                         f"its name has {len(cls.name)} characters")
        else:
            ident = cls.identifier
            _name_data(bv, record.address, f"{cls.name}::staticMetaObject", summary)
            _name_data(bv, record.stringdata, f"qt_meta_stringdata_{ident}", summary)
            _name_data(bv, record.data, f"qt_meta_data_{ident}", summary)
    if options.type_tables:
        if meta_type:
            _define_var(bv, record.address, types.get(f"struct {meta_type}"), summary)
        header = "QByteArrayData" if strings.kind == QT5 else "QtMocString"
        _define_var(bv, strings.address, types.array(f"struct {header}", len(strings)), summary)
        size = strings.chars_end - strings.chars_start
        if size > 0:
            _define_var(bv, strings.chars_start, types.array("char", size), summary)
        for span in data_spans(moc):
            text = "uint32_t" if span.type_name == "uint32_t" else f"struct {span.type_name}"
            _define_var(bv, record.data + 4 * span.index, types.array(text, span.count), summary)
    if options.comment_classes:
        _set_comment(bv, record.address, class_comment(cls), summary)


def _function_at(bv, addr: int, summary: ApplySummary, create: bool):
    func = bv.get_function_at(addr)
    if func is None and create and getattr(bv, "platform", None) is not None:
        func = bv.create_user_function(addr)
        if func is not None:
            summary.functions_created += 1
    return func


def _set_type(bv, func, prototype: str, summary: ApplySummary) -> None:
    try:
        type_obj, _name = bv.parse_type_string(prototype)
        func.set_user_type(type_obj)
        summary.functions_typed += 1
    except Exception as exc:
        _error(summary, f"could not set the type of {func.start:#x} to {prototype!r}: {exc}")


def _name_function(bv, addr: int, name: str, summary: ApplySummary) -> bool:
    named = _name(bv, addr, name, bn.SymbolType.FunctionSymbol, summary)
    if named:
        summary.functions_named += 1
    return named


def _store_summary(bv, md: QtMetadata, meta_type: str, merge: bool, helper_types: Sequence[str] = ()) -> None:
    """Store the summary of ``md`` as the view's state (``merge``: added to what an earlier run stored).

    The types the plugin defined stay its own: a run that defines no types
    (the type option off) keeps the names an earlier run recorded.
    """
    old = _load_state(bv)
    stored = metadata_summary(md)
    if len(md.classes) > MAX_SUMMARY_META_OBJECTS:
        log("warn", f"the view state lists the first {MAX_SUMMARY_META_OBJECTS} of {len(md.classes)} meta objects; "
                    "Export Metadata... writes every class")
    if meta_type and md.classes:
        stored["types_defined"] = [meta_type]
        stored["helper_types"] = sorted(set(helper_types))
    else:
        stored["types_defined"] = list(old["types_defined"])
        stored["helper_types"] = list(old["helper_types"])
    if merge:
        objects = {address: name for address, name in old["meta_objects"]}
        objects.update({address: name for address, name in stored["meta_objects"]})  # type: ignore[misc]
        stored["meta_objects"] = [[a, n] for a, n in sorted(objects.items())]
        # the stored lists are capped, so the count is the larger one: at least as many classes as before
        stored["classes"] = max(_stored_class_count(bv), len(md.classes), len(objects))
        for key in ("revisions", "layouts", "externals", "types_defined", "helper_types"):
            stored[key] = sorted(set(old[key]) | set(stored[key]))  # type: ignore[arg-type]
    stored["version"] = STATE_VERSION
    bv.store_metadata(STATE_KEY, stored)


def apply_metadata(bv, md: QtMetadata, options: ApplyOptions, *, progress: Progress = None,
                   cancelled: Cancelled = None, merge_stored: bool = False) -> ApplySummary:
    """Label and type every meta object, its tables and its ``qt_static_metacall`` in one undo step.

    The view's ``qt_meta.state`` metadata gets a summary of ``md`` (with
    ``merge_stored``, added to the summary an earlier run stored).
    """
    summary = ApplySummary()
    try:
        with _undo_group(bv) as state:
            try:
                meta_type = define_qt_types(bv, md, summary) if options.type_tables else "QMetaObject"
                types = _Types(bv)
                for index, cls in enumerate(md.classes):
                    if not index % 64:
                        _check_cancel(cancelled)
                        if progress is not None and index:
                            progress(f"Labelling meta objects ({index}/{len(md.classes)})")
                    try:
                        _label_class(bv, cls, meta_type, types, options, summary)
                        if options.name_metacall and cls.static_metacall:
                            func = _function_at(bv, cls.static_metacall, summary, True)
                            if len(cls.name) <= MAX_NAME_CHARS:
                                _name_function(bv, cls.static_metacall, f"{cls.name}::qt_static_metacall", summary)
                            if func is not None and options.type_methods:
                                _set_type(bv, func, static_metacall_prototype(), summary)
                    except AnalysisCancelled:
                        raise
                    except Exception as exc:
                        _error(summary, f"could not apply {cls.name} at {cls.address:#x}: {exc}")
            except AnalysisCancelled:
                summary.cancelled = True
                raise
    except AnalysisCancelled:
        summary.reverted = state.reverted
        return summary
    try:
        _store_summary(bv, md, meta_type if options.type_tables else "", merge_stored, summary.helper_types)
    except Exception as exc:
        log("debug", f"could not store metadata: {exc}")
    return summary


def _query(bv, key: str) -> Tuple[bool, object]:
    """``(found, value)`` of the view's metadata ``key``."""
    try:
        return True, bv.query_metadata(key)
    except Exception:  # not stored
        return False, None


def _str_list(value: object) -> List[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _int_list(value: object) -> List[int]:
    return [item for item in value if isinstance(item, int) and not isinstance(item, bool)] \
        if isinstance(value, list) else []


def _pair_list(value: object) -> List[List[object]]:
    if not isinstance(value, list):
        return []
    return [[item[0], item[1]] for item in value
            if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], int) and
            not isinstance(item[0], bool) and isinstance(item[1], str)]


def view_state_found(bv) -> bool:
    """The view holds state of an earlier recovery (under the current key or the first release's key)."""
    return _query(bv, STATE_KEY)[0] or _query(bv, LEGACY_KEY)[0]


def _stored_class_count(bv) -> int:
    """The ``classes`` count of the view's stored state (0 when missing or corrupt)."""
    try:
        found, value = _query(bv, STATE_KEY)
        if not found:
            found, value = _query(bv, LEGACY_KEY)
        elif not isinstance(value, dict) or value.get("version") != STATE_VERSION or \
                isinstance(value.get("version"), bool):
            return 0
        count = value.get("classes") if found and isinstance(value, dict) else None
        return count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 0
    except Exception as exc:  # a corrupt value must never break a command
        log("debug", f"ignored the stored class count: {exc}")
        return 0


def _load_state(bv) -> Dict[str, list]:
    """The view's stored state, with only well-typed fields (each one present, empty when missing or corrupt).

    The versioned ``qt_meta.state`` is read when present (a version other than
    :data:`STATE_VERSION` counts as empty); otherwise the unversioned value the
    first release stored under ``qt_meta`` is read as version 0.
    """
    try:
        raw: Dict = {}
        found, value = _query(bv, STATE_KEY)
        if found:
            version = value.get("version") if isinstance(value, dict) else None
            if isinstance(value, dict) and isinstance(version, int) and not isinstance(version, bool) and \
                    version == STATE_VERSION:
                raw = value
        else:
            found, value = _query(bv, LEGACY_KEY)
            if found and isinstance(value, dict):
                raw = value
        return {"types_defined": _str_list(raw.get("types_defined")),
                "helper_types": _str_list(raw.get("helper_types")),
                "layouts": _str_list(raw.get("layouts")), "externals": _str_list(raw.get("externals")),
                "revisions": _int_list(raw.get("revisions")), "meta_objects": _pair_list(raw.get("meta_objects"))}
    except Exception as exc:  # a corrupt value must never break a command
        log("debug", f"ignored the stored state: {exc}")
        return {"types_defined": [], "helper_types": [], "layouts": [], "externals": [], "revisions": [],
                "meta_objects": []}


def apply_bindings(bv, md: QtMetadata, bindings: Dict[int, Binding], options: ApplyOptions,
                   summary: ApplySummary, *, cancelled: Cancelled = None, abi: Optional[Abi] = None,
                   progress: Progress = None) -> None:
    """Name (and, where unambiguous, type) every function a binding identifies (``abi``: see :func:`view_abi`).

    ``cancelled`` is polled and ``progress`` told the count every 256 bindings.
    """
    abi = abi if abi is not None else view_abi(bv)
    enums = enum_type_map(md.classes)
    class_enums: Dict[int, Dict[str, Optional[str]]] = {}  # per class, built once for all its methods
    classes = md.by_name
    by_address = md.by_address
    ordered = sorted(bindings.items())
    with _undo_group(bv):
        for index, (addr, binding) in enumerate(ordered):
            if not index % 256:
                _check_cancel(cancelled)
                if progress is not None:
                    progress(f"Naming methods ({index}/{len(ordered)})")
            segment = bv.get_segment_at(addr)
            if segment is None or not getattr(segment, "executable", False):
                continue
            try:
                func = _function_at(bv, addr, summary, True)
                # a crafted name is neither a symbol nor a type name (the comment clips it)
                plausible = len(binding.class_name) <= MAX_NAME_CHARS and len(binding.member) <= MAX_NAME_CHARS
                if options.name_methods and plausible:
                    _name_function(bv, addr, binding.name, summary)
                if func is not None:
                    _set_comment(bv, addr, [binding.describe()], summary, func)
                cls = by_address.get(binding.class_address) if binding.class_address is not None else \
                    classes.get(binding.class_name)
                if options.type_methods and func is not None and binding.method is not None and cls is not None and \
                        plausible:
                    local = class_enums.get(cls.address)
                    if local is None:
                        local = class_enums[cls.address] = class_enum_types(cls)
                    prototype = method_prototype(cls, binding.method, abi, enums, local)
                    if prototype is not None:
                        _set_type(bv, func, prototype, summary)
            except AnalysisCancelled:
                raise
            except Exception as exc:
                _error(summary, f"could not apply {binding.name} at {addr:#x}: {exc}")


def apply_connections(bv, edges: Sequence[ConnectEdge], notes: Sequence[EmitNote],
                      functions: Mapping[MethodKey, int], signal_sites: Dict[int, int],
                      summary: ApplySummary, *, string_only: Sequence[StringUse] = (),
                      cancelled: Cancelled = None, progress: Progress = None) -> None:
    """Comment connect sites and emits, and add cross-references for the connections.

    ``functions`` maps ``(class, method index)`` (see :func:`method_functions`) to the method's
    function; ``signal_sites`` maps a signal function to its activate call.
    A connection with a known signal function and slot function gets a
    reference from the signal's activate call to the slot (so the slot's
    callers show the signals that reach it), and the connect site gets
    references to both functions (unless a side is ambiguous: more than
    ``MAX_CANDIDATES`` candidates).  ``cancelled`` is polled, and ``progress``
    told the count, every 256 items (edges, then string uses and emits); a
    cancelled run raises :class:`AnalysisCancelled` and reverts its changes.
    """
    total = len(edges) + len(string_only) + len(notes)
    done = 0

    def step() -> None:
        nonlocal done
        if not done % 256:
            _check_cancel(cancelled)
            if progress is not None:
                progress(f"Annotating connections ({done}/{total})")
        done += 1

    with _undo_group(bv):
        for edge in edges:
            step()
            func = bv.get_function_at(edge.function)
            if func is None:
                continue
            try:
                _set_comment(bv, edge.site, [edge.describe()], summary, func)
                if edge.signal_total <= MAX_CANDIDATES and edge.slot_total <= MAX_CANDIDATES:
                    for ref in edge.signals + edge.slots:
                        target = _method_function(functions, ref)
                        if target is not None:
                            func.add_user_code_ref(edge.site, target)
                            summary.code_refs += 1
                signal, slot = edge.signal, edge.slot
                if signal is not None and slot is not None:
                    sender = _method_function(functions, signal)
                    receiver = _method_function(functions, slot)
                    if sender is not None and receiver is not None:
                        sender_func = bv.get_function_at(sender)
                        if sender_func is not None:
                            sender_func.add_user_code_ref(signal_sites.get(sender, sender), receiver)
                            summary.code_refs += 1
            except Exception as exc:
                _error(summary, f"could not annotate the connection at {edge.site:#x}: {exc}")
        for use in string_only:
            step()
            func = bv.get_function_at(use.function)
            if func is not None:
                _set_comment(bv, use.site, [f"uses {use.string.text}"], summary, func)
        for note in notes:
            step()
            func = bv.get_function_at(note.function)
            if func is not None:
                _set_comment(bv, note.site, [note.text], summary, func)


def remove_comments(bv, *, progress: Progress = None, cancelled: Cancelled = None) -> int:
    """Remove every ``[qt-meta]`` comment line (view and function comments) in one undo step."""
    count = 0
    with _undo_group(bv):
        for addr, text in dict(getattr(bv, "address_comments", None) or {}).items():
            if has_plugin_lines(text):  # a comment that only mentions [qt-meta] is left as it is
                bv.set_comment_at(addr, strip_comment(text))
                count += 1
        functions = list(getattr(bv, "functions", None) or [])
        for index, func in enumerate(functions):
            if not index % 2048:
                _check_cancel(cancelled)
                if progress is not None and index:
                    progress(f"Removing comments ({index}/{len(functions)} functions)")
            for addr, text in dict(getattr(func, "comments", None) or {}).items():
                if has_plugin_lines(text):
                    func.set_comment_at(addr, strip_comment(text))
                    count += 1
    return count


def is_internal_function(bv) -> Callable[[int], bool]:
    """A predicate: ``addr`` is code of the binary (not an import, extern or PLT stub)."""
    external = (bn.SymbolType.ImportedFunctionSymbol, bn.SymbolType.ImportAddressSymbol,
                bn.SymbolType.ExternalSymbol, bn.SymbolType.ImportedDataSymbol)
    cache: Dict[int, bool] = {}

    def check(addr: int) -> bool:
        if addr not in cache:
            symbol = bv.get_symbol_at(addr)
            segment = bv.get_segment_at(addr)
            func = bv.get_function_at(addr)
            cache[addr] = segment is not None and bool(getattr(segment, "executable", False)) and \
                (symbol is None or symbol.type not in external) and \
                not (func is not None and getattr(func, "is_thunk", False))
        return cache[addr]

    return check


MethodKey = Tuple[Union[str, int], int]


def _method_function(functions: Mapping[MethodKey, int], ref: MethodRef) -> Optional[int]:
    """The function of ``ref``: by its class's meta object when known, else by class name."""
    if ref.class_address is not None:
        found = functions.get((ref.class_address, ref.index))
        if found is not None:
            return found
    return functions.get((ref.class_name, ref.index))


def method_functions(bindings: Dict[int, Binding], md: Optional[QtMetadata] = None) -> Dict[MethodKey, int]:
    """``{(class, method index): function}`` from the bindings of methods.

    The class is the meta-object address when the binding knows it (two
    classes may share a name), else the class name.  With ``md``, the clones
    of a method (the entries moc writes for calls that leave out default
    arguments) map to the method's function too.
    """
    out: Dict[MethodKey, int] = {}
    classes = md.by_name if md is not None else {}
    by_address = md.by_address if md is not None else {}
    for addr, binding in sorted(bindings.items()):
        method = binding.method
        if method is None or method.kind == "constructor":
            continue
        key: Union[str, int] = binding.class_name if binding.class_address is None else binding.class_address
        out.setdefault((key, method.index), addr)
        cls = classes.get(binding.class_name) if binding.class_address is None else by_address.get(key)
        if cls is None or method.cloned:
            continue
        for clone in cls.moc.methods[method.index + 1:]:
            if not clone.cloned or clone.name != method.name:
                break
            out.setdefault((key, clone.index), addr)
    return out


def method_refs(md: QtMetadata, functions: Dict[MethodKey, int]) -> Dict[int, MethodRef]:
    """``{function: MethodRef}`` for the method functions.

    A function that is a method and its default-argument clones (see
    :func:`method_functions`) is described by the method itself, with its
    full signature; only a function known through clones alone gets a clone.
    """
    out: Dict[int, MethodRef] = {}
    full: Set[int] = set()  # functions described by a method that is not a clone
    classes = md.by_name
    by_address = md.by_address
    for (key, index), addr in functions.items():
        cls = by_address.get(key) if isinstance(key, int) else classes.get(key)
        method = cls.moc.method(index) if cls is not None else None
        if cls is None or method is None or addr in full or (addr in out and method.cloned):
            continue
        out[addr] = MethodRef(cls.name, index, method.kind, method.signature,
                              cls.address if isinstance(key, int) else None)
        if not method.cloned:
            full.add(addr)
    return out
