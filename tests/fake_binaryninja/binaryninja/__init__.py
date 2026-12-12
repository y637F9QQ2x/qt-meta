"""Offline stand-in for the parts of the Binary Ninja Python API this plugin uses (tests only).

Signatures follow the real API (``tests/test_api_conformance.py`` compares
them with Binary Ninja 6.0's Python sources when an installation is found),
so a wrong argument list fails here as it would in the product.
Module-level lists record what the plugin did; ``_reset_all()`` clears every
piece of shared state between tests.

The views model what the plugin reads: segments, sections, symbols, data
variables, comments, user types (``parse_types_from_string`` has a small C
parser for the declarations the plugin emits, and computes struct sizes with
natural alignment), functions with basic blocks, parameter values at call
sites, constants referenced by instructions, Low Level IL operations and
High Level IL trees, code references, and undo actions.
"""

from __future__ import annotations

import enum
import json
import re
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

FAKE = True

# --------------------------------------------------------------------------- enums (values copied from enums.py)


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7


class LowLevelILOperation(enum.IntEnum):
    LLIL_NOP = 0
    LLIL_SET_REG = 1
    LLIL_STORE = 9
    LLIL_JUMP = 54
    LLIL_CALL = 56
    LLIL_TAILCALL = 58


class HighLevelILOperation(enum.IntEnum):
    HLIL_NOP = 0
    HLIL_BLOCK = 1
    HLIL_IF = 2
    HLIL_WHILE = 3
    HLIL_SWITCH = 6
    HLIL_CASE = 7
    HLIL_BREAK = 8
    HLIL_RET = 11
    HLIL_VAR_INIT = 16
    HLIL_ASSIGN = 17
    HLIL_VAR = 21
    HLIL_DEREF = 25
    HLIL_CONST = 30
    HLIL_CONST_PTR = 32
    HLIL_IMPORT = 35
    HLIL_ADD = 36
    HLIL_SX = 63
    HLIL_ZX = 64
    HLIL_LOW_PART = 65
    HLIL_CALL = 66
    HLIL_CMP_E = 67
    HLIL_CMP_NE = 68
    HLIL_TAILCALL = 81


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def _reset_all() -> None:
    BinaryViewType.reset()
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    cancel_after: Optional[int] = None  # test hook: report cancelled after this many progress updates

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def __getattribute__(self, name: str) -> Any:
        if name == "cancelled":
            limit = type(self).cancel_after
            if limit is not None and len(object.__getattribute__(self, "progress_history")) > limit:
                return True
        return object.__getattribute__(self, name)

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    ok = buttons == MessageBoxButtonSet.OKButtonSet
    default = MessageBoxButtonResult.OKButton if ok else MessageBoxButtonResult.YesButton
    return _answer("show_message_box", (title, text), default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8,
                 endianness: Endianness = Endianness.LittleEndian) -> None:
        self.name = name
        self.address_size = address_size
        self.endianness = endianness

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None) -> None:
        self.name = name
        self.arch = arch

    def __repr__(self) -> str:
        return f"<platform: {self.name}>"


class QualifiedName:
    """Just enough of ``types.QualifiedName``: hashable, compares equal to its string form."""

    def __init__(self, name: Any = None) -> None:
        if isinstance(name, QualifiedName):
            self.name = list(name.name)
        elif isinstance(name, (list, tuple)):
            self.name = [str(n) for n in name]
        else:
            self.name = [] if name is None else [str(name)]

    def __str__(self) -> str:
        return "::".join(self.name)

    def __repr__(self) -> str:
        return repr(str(self))

    def __hash__(self) -> int:
        return hash(str(self))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, QualifiedName):
            return self.name == other.name
        if isinstance(other, str):
            return str(self) == other
        return NotImplemented


class Type:
    """A parsed type: ``kind`` is struct/enum/function/pointer/array/primitive; ``width`` is its size."""

    def __init__(self, kind: str, width: int, text: str = "", members: Sequence[Tuple[int, str, str]] = (),
                 target: str = "", alignment: int = 1) -> None:
        self.kind = kind
        self.width = width
        self.text = text
        self.members = list(members)  # (offset, name, type text)
        self.target = target
        self.alignment = alignment

    def immutable_copy(self) -> "Type":
        return self

    @staticmethod
    def array(type: "Type", count: int) -> "Type":
        if not isinstance(type, Type) or not isinstance(count, int) or count < 0:
            raise TypeError("Type.array needs a Type and a count")
        return Type("array", type.width * count, f"{type.text}[{count:#x}]", target=type.text,
                    alignment=type.alignment)

    def __str__(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return f"<type: {self.text}>"


class BasicTypeParserResult:
    def __init__(self, types: Dict[QualifiedName, Type], variables: Dict[QualifiedName, Type],
                 functions: Dict[QualifiedName, Type]) -> None:
        self.types = types
        self.variables = variables
        self.functions = functions


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Optional[SymbolBinding] = None, namespace: Any = None,
                 ordinal: int = 0, auto: bool = False) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        self.type = SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name
        self.binding = binding if binding is not None else SymbolBinding.NoBinding
        self.namespace = namespace
        self.ordinal = ordinal
        self.auto = auto

    @property
    def name(self) -> str:
        return self.raw_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.name!r} @ {self.address:#x}{' (auto)' if self.auto else ''}>"


class Symbol(CoreSymbol):
    def __init__(self, sym_type, addr, short_name, full_name=None, raw_name=None, binding=None, namespace=None,
                 ordinal=0):
        if not isinstance(short_name, str):
            raise TypeError("symbol names are strings")
        super().__init__(sym_type, addr, short_name, full_name, raw_name, binding, namespace, ordinal, auto=False)


def auto_symbol(sym_type: SymbolType, addr: int, name: str, raw_name: Optional[str] = None) -> CoreSymbol:
    """Test helper: a symbol as analysis or a loader would create it."""
    return CoreSymbol(sym_type, addr, name, raw_name=raw_name, auto=True)


class Segment:
    def __init__(self, start: int, length: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable,
                 data_length: Optional[int] = None) -> None:
        self._start = start
        self._length = length
        self._data_length = length if data_length is None else data_length
        self.flags = int(flags)

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def data_length(self) -> int:
        """The bytes of the segment backed by the file (the rest is zero-filled)."""
        return self._data_length

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)

    def __repr__(self) -> str:
        return f"<segment: {self.start:#x}-{self.end:#x}>"


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self._name = name
        self._start = start
        self._length = length
        self._semantics = semantics

    @property
    def name(self) -> str:
        return self._name

    @property
    def start(self) -> int:
        return self._start

    @property
    def length(self) -> int:
        return self._length

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def semantics(self) -> SectionSemantics:
        return self._semantics


class FileMetadata:
    _next_session = [1]

    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self._session_id = FileMetadata._next_session[0]
        FileMetadata._next_session[0] += 1

    @property
    def session_id(self) -> int:
        return self._session_id


class DataVariable:
    def __init__(self, address: int, type_obj: Type, auto_discovered: bool = False) -> None:
        self.address = address
        self.type = type_obj
        self.auto_discovered = auto_discovered


class ReferenceSource:
    def __init__(self, function: Optional["Function"], arch: Optional[Architecture], address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address


class RegisterValue:
    def __init__(self, value: int = 0, offset: int = 0,
                 type: RegisterValueType = RegisterValueType.UndeterminedValue, confidence: int = 255,
                 size: int = 0) -> None:
        self.value = value
        self.offset = offset
        self.type = type
        self.confidence = confidence
        self.size = size


class ConstantReference:
    def __init__(self, value: int, size: int, pointer: bool, intermediate: bool) -> None:
        self.value = value
        self.size = size
        self.pointer = pointer
        self.intermediate = intermediate


class Variable:
    """A function variable; equal when function and identifier match (like the real ``Variable``)."""

    def __init__(self, func: Any, source_type: int, index: int, storage: int) -> None:
        self._function = func
        self.source_type = source_type
        self.index = index
        self.storage = storage

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Variable) and (self._function, self.source_type, self.index, self.storage) == \
            (other._function, other.source_type, other.index, other.storage)

    def __hash__(self) -> int:
        return hash((id(self._function), self.source_type, self.index, self.storage))

    def __repr__(self) -> str:
        return f"<var {self.index}>"


class BasicBlock:
    def __init__(self, function: "Function", start: int, end: int) -> None:
        self._function = function
        self._start = start
        self._end = end

    @property
    def function(self) -> "Function":
        return self._function

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._end

    @property
    def length(self) -> int:
        return self._end - self._start


class FakeLLILInstruction:
    def __init__(self, operation: LowLevelILOperation, address: int) -> None:
        self.operation = LowLevelILOperation(operation)
        self.address = address


class FakeHLILInstruction:
    """An HLIL instruction: an operation and named operands (``detailed_operands``, also attributes)."""

    def __init__(self, operation: HighLevelILOperation, operands: List[Tuple[str, Any, str]], address: int = 0) -> None:
        self._operation = HighLevelILOperation(operation)
        self._operands = list(operands)
        self._address = address
        self.broken = False

    @property
    def operation(self) -> HighLevelILOperation:
        if self.broken:
            raise RuntimeError("the core rejected this expression")
        return self._operation

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return list(self._operands)

    @property
    def address(self) -> int:
        return self._address

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        for operand, value, _ in self.__dict__.get("_operands", ()):
            if operand == name:
                return value
        raise AttributeError(name)

    def __repr__(self) -> str:
        return f"<{self._operation.name} @ {self._address:#x}>"


class FakeHLILFunction:
    def __init__(self, source_function: Any, root: Optional[FakeHLILInstruction]) -> None:
        self.source_function = source_function
        self._root = root

    @property
    def root(self) -> Optional[FakeHLILInstruction]:
        return self._root


class BinaryViewType:
    """Only the analysis-completion event registry."""

    completion_callbacks: List[Callable] = []

    @classmethod
    def reset(cls) -> None:
        cls.completion_callbacks = []

    @staticmethod
    def add_binaryview_initial_analysis_completion_event(callback: Callable) -> None:
        if not callable(callback):
            raise TypeError("callback must be callable")
        BinaryViewType.completion_callbacks.append(callback)

    @classmethod
    def _fire(cls, view: "BinaryView") -> None:
        for callback in list(cls.completion_callbacks):
            callback(view)


class Function:
    def __init__(self, view: "BinaryView", start: int, platform: Optional[Platform] = None) -> None:
        self._view = view
        self._start = start
        self._platform = platform
        self.comments: Dict[int, str] = {}
        self.user_type: Optional[Type] = None
        self.code_refs_added: List[Tuple[int, int]] = []
        self.blocks: List[Tuple[int, int]] = [(start, start + 0x40)]
        self.parameters: Dict[Tuple[int, int], RegisterValue] = {}  # (call site, index) -> value
        self.constants: Dict[int, List[ConstantReference]] = {}
        self.llil_ops: Dict[int, LowLevelILOperation] = {}
        self.params: List[Variable] = []
        self.hlil_root: Optional[FakeHLILInstruction] = None
        self.hlil_error: Optional[BaseException] = None
        self.thunk = False

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def platform(self) -> Optional[Platform]:
        return self._platform

    @property
    def arch(self) -> Optional[Architecture]:
        return self._platform.arch if self._platform is not None else self._view.arch

    @property
    def symbol(self) -> CoreSymbol:
        found = self._view.get_symbol_at(self._start)
        return found if found is not None else auto_symbol(SymbolType.FunctionSymbol, self._start,
                                                           f"sub_{self._start:x}")

    @property
    def name(self) -> str:
        return self.symbol.name

    @property
    def is_thunk(self) -> bool:
        return self.thunk

    @property
    def basic_blocks(self) -> List[BasicBlock]:
        return [BasicBlock(self, lo, hi) for lo, hi in self.blocks]

    @property
    def parameter_vars(self) -> List[Variable]:
        return list(self.params)

    @property
    def hlil(self) -> Optional[FakeHLILFunction]:
        if self.hlil_error is not None:
            raise self.hlil_error
        return FakeHLILFunction(self, self.hlil_root) if self.hlil_root is not None else None

    @property
    def type(self) -> Optional[Type]:
        return self.user_type

    def get_basic_block_at(self, addr: int, arch: Optional[Architecture] = None) -> Optional[BasicBlock]:
        for lo, hi in self.blocks:
            if lo <= addr < hi:
                return BasicBlock(self, lo, hi)
        return None

    def get_parameter_at(self, addr: int, func_type: Optional[Type], i: int,
                         arch: Optional[Architecture] = None) -> RegisterValue:
        return self.parameters.get((addr, i), RegisterValue())

    def get_low_level_il_at(self, addr: int, arch: Optional[Architecture] = None) -> Optional[FakeLLILInstruction]:
        op = self.llil_ops.get(addr)
        return FakeLLILInstruction(op, addr) if op is not None else None

    def get_constants_referenced_by(self, addr: int, arch: Optional[Architecture] = None) -> List[ConstantReference]:
        return list(self.constants.get(addr, []))

    def add_user_code_ref(self, from_addr: int, to_addr: int, arch: Optional[Architecture] = None) -> None:
        self.code_refs_added.append((from_addr, to_addr))
        self._view.mutations.append(("code_ref", from_addr))

    def set_user_type(self, value: Any) -> None:
        if isinstance(value, str):
            value, _ = self._view.parse_type_string(value)
        if not isinstance(value, Type) or value.kind != "function":
            raise TypeError("a function type is needed")
        self.user_type = value
        self._view.mutations.append(("function_type", self._start))

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._view.mutations.append(("function_comment", addr))
        self.comments[addr] = comment

    def __repr__(self) -> str:
        return f"<func: {self._start:#x}>"


_METADATA_TYPES = (str, bytes, int, float, bool, list, tuple, dict)


def _check_metadata(value: Any, depth: int = 0) -> None:
    if depth > 64:
        raise ValueError("metadata nests too deeply")
    if value is None or not isinstance(value, _METADATA_TYPES):
        raise ValueError(f"{type(value).__name__} cannot be stored as metadata")
    if isinstance(value, int) and not isinstance(value, bool) and not -(1 << 63) <= value < (1 << 64):
        raise ValueError("integer metadata must fit in 64 bits")
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_metadata(item, depth + 1)
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata dictionary keys must be strings")
            _check_metadata(item, depth + 1)


class BinaryView:
    """Bytearray-backed view with the subset of ``BinaryView`` the plugin uses."""

    def __init__(self, data: bytes = b"", *, start: int = 0, arch: Optional[Architecture] = None,
                 platform: Optional[Platform] = None, segments: Optional[Sequence[Segment]] = None,
                 sections: Optional[Sequence[Section]] = None, view_type: str = "ELF",
                 filename: str = "sample.bin", parent_view: Optional["BinaryView"] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self.arch = arch if arch is not None else Architecture()
        self.platform = platform
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.parent_view = parent_view
        self._segments = list(segments) if segments is not None else [Segment(start, len(data))]
        self._sections = {s.name: s for s in (sections or [])}
        self.comments: Dict[int, str] = {}
        self._functions: Dict[int, Function] = {}
        self._user_symbols: Dict[int, CoreSymbol] = {}
        self._auto_symbols: Dict[int, List[CoreSymbol]] = {}
        self._metadata: Dict[str, Any] = {}
        self.user_types: Dict[QualifiedName, Type] = {}
        self.data_vars: Dict[int, DataVariable] = {}
        self.undo_groups = 0
        self.mutations: List[tuple] = []
        self.analysis_updates = 0
        self.parsed_sources: List[str] = []
        self.code_refs: List[Tuple[int, int, Optional[int]]] = []  # (source, target, function start)
        self.callees: Dict[int, List[int]] = {}
        self.instruction_length = 4
        self.reverted = 0
        self._session: Dict[str, Any] = {}
        self._snapshots: List[tuple] = []
        self.fail_symbols = False

    # -- state snapshots for revert
    def _snapshot(self) -> tuple:
        return (dict(self._user_symbols), dict(self.comments), dict(self._functions),
                {a: dict(f.comments) for a, f in self._functions.items()}, dict(self.user_types),
                dict(self.data_vars), dict(self._metadata))

    def _restore(self, snap: tuple) -> None:
        (self._user_symbols, self.comments, self._functions, comments, self.user_types, self.data_vars,
         self._metadata) = snap
        for addr, func in self._functions.items():
            func.comments = dict(comments.get(addr, {}))
        self.reverted += 1

    @property
    def session_data(self) -> Dict[str, Any]:
        return self._session

    @property
    def address_comments(self) -> Dict[int, str]:
        return dict(self.comments)

    # -- references (test setup through add_code_ref)
    def add_code_ref(self, source: int, target: int, function: Optional[int] = None) -> None:
        """Test helper (not part of the real API): an instruction at ``source`` references ``target``."""
        self.code_refs.append((source, target, function))

    def get_code_refs(self, addr: int, length: Optional[int] = None,
                      max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        end = addr + (length or 1)
        for source, target, function in self.code_refs:
            if addr <= target < end:
                func = self._functions.get(function) if function is not None else None
                yield ReferenceSource(func, self.arch, source)

    def get_callees(self, addr: int, func: Optional[Function] = None,
                    arch: Optional[Architecture] = None) -> List[int]:
        return list(self.callees.get(addr, []))

    def get_instruction_length(self, addr: int, arch: Optional[Architecture] = None) -> int:
        return self.instruction_length

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self.arch.address_size if self.arch is not None else 8

    @property
    def endianness(self) -> Endianness:
        return self.arch.endianness if self.arch is not None else Endianness.LittleEndian

    def read(self, addr: int, length: int) -> bytes:
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo and addr >= self._start else b""

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    @property
    def sections(self) -> Dict[str, Section]:
        return dict(self._sections)

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        return next((s for s in self._segments if s.start <= addr < s.end), None)

    # -- functions
    @property
    def functions(self) -> List[Function]:
        return [self._functions[a] for a in sorted(self._functions)]

    def add_fake_function(self, start: int) -> Function:
        """Test helper (not part of the real API): a function found by analysis."""
        func = Function(self, start, self.platform)
        self._functions[start] = func
        return func

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        return self._functions.get(addr)

    def create_user_function(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        if plat is None:
            if self.platform is None:
                raise Exception("Attempting to call create_user_function with no specified platform")
            plat = self.platform
        if not self._start <= addr < self.end:
            return None
        func = Function(self, addr, plat)
        self._functions[addr] = func
        self.mutations.append(("function", addr))
        return func

    def update_analysis_and_wait(self) -> None:
        self.analysis_updates += 1

    # -- symbols
    def define_user_symbol(self, sym: CoreSymbol) -> None:
        if not isinstance(sym, CoreSymbol):
            raise TypeError("define_user_symbol needs a Symbol")
        self._user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def define_auto_symbol(self, sym: CoreSymbol) -> None:
        sym.auto = True
        self._auto_symbols.setdefault(sym.address, []).append(sym)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        if addr in self._user_symbols:
            return self._user_symbols[addr]
        found = self._auto_symbols.get(addr)
        return found[0] if found else None

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None,
                    namespace: Any = None) -> List[CoreSymbol]:
        if self.fail_symbols:
            raise RuntimeError("symbols are not available")
        out = list(self._user_symbols.values())
        for addr, symbols in self._auto_symbols.items():
            out.extend(symbols)
        if start is not None:
            out = [s for s in out if start <= s.address < start + (length or 1)]
        return sorted(out, key=lambda s: s.address)

    @property
    def symbols(self) -> Dict[str, List[CoreSymbol]]:
        result: Dict[str, List[CoreSymbol]] = {}
        for sym in self.get_symbols() if not self.fail_symbols else []:
            result.setdefault(sym.name, []).append(sym)
        return result

    # -- metadata
    def store_metadata(self, key: str, md: Any,
                       flags: Any = MetadataStoreFlag.MetadataStorePersistent
                       | MetadataStoreFlag.MetadataStoreMarksAnalysisChanged,
                       isAuto: Optional[bool] = None) -> None:
        _check_metadata(md)
        self._metadata[key] = json.loads(json.dumps(md))

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return self._metadata[key]

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        self.comments[addr] = comment

    # -- undo (an exception inside a transaction reverts it, as in Binary Ninja)
    @contextmanager
    def undoable_transaction(self):
        self.undo_groups += 1
        snap = self._snapshot()
        try:
            yield
        except Exception:
            self._restore(snap)
            raise

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self._snapshots.append(self._snapshot())
        return f"undo-{len(self._snapshots)}"

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        if self._snapshots:
            self._snapshots.pop()

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        if self._snapshots:
            self._restore(self._snapshots.pop())

    # -- types
    def parse_types_from_string(self, text: str, options: Optional[List[str]] = None,
                                include_dirs: Optional[List[str]] = None,
                                import_dependencies: bool = True) -> BasicTypeParserResult:
        if not isinstance(text, str):
            raise ValueError("Source must be a string")
        self.parsed_sources.append(text)
        types = _CParser(self).parse(text)
        return BasicTypeParserResult({QualifiedName(n): t for n, t in types.items()}, {}, {})

    def parse_type_string(self, text: str, import_dependencies: bool = True) -> Tuple[Type, QualifiedName]:
        return _CParser(self).declaration(text)

    def define_user_type(self, name: Any, type_obj: Any) -> None:
        if not isinstance(type_obj, Type):
            raise TypeError("define_user_type needs a Type")
        self.user_types[QualifiedName(name)] = type_obj
        self.mutations.append(("type", str(QualifiedName(name))))

    def get_type_by_name(self, name: Any) -> Optional[Type]:
        return self.user_types.get(QualifiedName(name))

    @property
    def types(self) -> Dict[QualifiedName, Type]:
        return dict(self.user_types)

    def define_user_data_var(self, addr: int, var_type: Any, name: Any = None) -> Optional[DataVariable]:
        if not isinstance(var_type, Type):
            raise TypeError("define_user_data_var needs a Type here")
        self.data_vars[addr] = DataVariable(addr, var_type, False)
        self.mutations.append(("data_var", addr))
        return self.data_vars[addr]

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))


FakeBinaryView = BinaryView


# --------------------------------------------------------------------------- C declaration parser (fake)

_PRIMITIVES = {"int8_t": 1, "uint8_t": 1, "int16_t": 2, "uint16_t": 2, "int32_t": 4, "uint32_t": 4,
               "int64_t": 8, "uint64_t": 8, "bool": 1, "float": 4, "double": 8, "char": 1, "void": 0,
               "intptr_t": -1, "uintptr_t": -1, "size_t": -1, "int": 4}
_TOKEN = re.compile(r"\s*(?:([A-Za-z_][A-Za-z0-9_]*)|(0x[0-9a-fA-F]+|\d+)|(\.\.\.|[{};*\[\](),:=])|(\S))")
_CONVENTIONS = {"__thiscall", "__cdecl", "__stdcall", "__fastcall"}


class _CParser:
    """Enough C for the plugin's declarations: structs, enums, typedef-free fields, pointers, function types."""

    def __init__(self, view: BinaryView) -> None:
        self.view = view
        self.ptr = view.address_size
        self.defined: Dict[str, Type] = {}
        self.pos = 0
        self.toks: List[str] = []

    def tokenize(self, text: str) -> None:
        out = []
        pos = 0
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
        while pos < len(text):
            match = _TOKEN.match(text, pos)
            if match is None:
                break
            pos = match.end()
            if match.group(4):
                raise SyntaxError(f"unexpected character {match.group(4)!r}")
            out.append(next(g for g in match.groups() if g))
        self.toks = out
        self.pos = 0

    def peek(self) -> str:
        return self.toks[self.pos] if self.pos < len(self.toks) else ""

    def take(self, expected: Optional[str] = None) -> str:
        if self.pos >= len(self.toks):
            raise SyntaxError("unexpected end of input")
        token = self.toks[self.pos]
        if expected is not None and token != expected:
            raise SyntaxError(f"expected {expected!r}, got {token!r}")
        self.pos += 1
        return token

    def lookup(self, kind: str, name: str) -> Optional[Type]:
        return self.defined.get(name) or self.view.user_types.get(QualifiedName(name))

    def base(self) -> Type:
        """A base type with qualifiers removed: primitive, ``struct X`` or ``enum X``."""
        while self.peek() in ("const", "volatile", "unsigned", "signed"):
            self.take()
        token = self.take()
        if token in ("struct", "enum"):
            name = self.take()
            found = self.lookup(token, name)
            if found is not None:
                return found
            return Type("incomplete", 0, f"{token} {name}", target=name)
        if token in _PRIMITIVES:
            width = _PRIMITIVES[token]
            width = self.ptr if width < 0 else width
            while self.peek() in ("const", "volatile"):
                self.take()
            return Type("primitive", width, token, alignment=max(1, width))
        found = self.lookup("", token)
        if found is None:
            raise SyntaxError(f"unknown type name {token!r}")
        return found

    def pointers(self, base: Type) -> Type:
        result = base
        while self.peek() in ("*", "const", "volatile"):
            if self.take() == "*":
                result = Type("pointer", self.ptr, f"{result.text}*", target=result.text, alignment=self.ptr)
        return result

    def params(self) -> List[Tuple[Type, str]]:
        self.take("(")
        out: List[Tuple[Type, str]] = []
        if self.peek() == ")":
            self.take()
            return out
        while True:
            if self.peek() == "...":
                self.take()
            else:
                ptype = self.pointers(self.base())
                name = self.take() if self.peek() not in (",", ")") else ""
                if ptype.kind == "incomplete":
                    raise SyntaxError(f"parameter has incomplete type {ptype.text}")
                if ptype.text == "void" and name:
                    raise SyntaxError("parameter of type void")
                out.append((ptype, name))
            if self.take() == ")":
                return out

    def declaration(self, text: str) -> Tuple[Type, QualifiedName]:
        """``type`` or ``ret [convention] name(params)``."""
        self.tokenize(text.strip().rstrip(";"))
        result = self.pointers(self.base())
        while self.peek() in _CONVENTIONS:
            self.take()
        name = ""
        if self.peek() and self.peek() not in ("(", ""):
            name = self.take()
        if self.peek() == "(":
            params = self.params()
            text_params = ", ".join(f"{t.text} {n}".strip() for t, n in params)
            result = Type("function", 0, f"{result.text} ({text_params})", target=result.text,
                          members=[(i, n, t.text) for i, (t, n) in enumerate(params)])
        if self.pos != len(self.toks):
            raise SyntaxError(f"unexpected {self.peek()!r}")
        if result.kind == "incomplete":
            return Type("named", 0, result.text, target=result.target), QualifiedName(name)
        return result, QualifiedName(name)

    def parse(self, text: str) -> Dict[str, Type]:
        self.tokenize(text)
        while self.pos < len(self.toks):
            token = self.take()
            if token == "struct":
                self.struct()
            elif token == "enum":
                self.enum()
            else:
                raise SyntaxError(f"unexpected token {token!r}")
        return dict(self.defined)

    def enum(self) -> None:
        name = self.take()
        width = 4
        if self.peek() == ":":
            self.take()
            width = self.base().width
        self.take("{")
        members = []
        value = 0
        while self.peek() != "}":
            member = self.take()
            if self.peek() == "=":
                self.take()
                value = int(self.take(), 0)
            members.append((value, member, ""))
            value += 1
            if self.peek() == ",":
                self.take()
        self.take("}")
        self.take(";")
        self.defined[name] = Type("enum", width, f"enum {name}", members, alignment=width)

    def struct(self) -> None:
        name = self.take()
        if self.peek() == ";":
            self.take()
            return
        self.take("{")
        members = []
        offset = 0
        align = 1
        seen = set()
        while self.peek() != "}":
            field_type = self.pointers(self.base())
            if self.peek() == "(":  # function pointer member: ret (* name)(params);
                self.take("(")
                self.take("*")
                member = self.take()
                self.take(")")
                self.params()
                field_type = Type("pointer", self.ptr, f"{field_type.text} (*)()", alignment=self.ptr)
            else:
                member = self.take()
            count = 1
            while self.peek() == "[":
                self.take()
                count *= int(self.take(), 0)
                self.take("]")
            self.take(";")
            if field_type.kind == "incomplete" or field_type.width == 0:
                raise SyntaxError(f"field {member} has incomplete type {field_type.text}")
            if member in seen:
                raise SyntaxError(f"duplicate member {member}")
            seen.add(member)
            field_align = field_type.alignment
            offset = (offset + field_align - 1) // field_align * field_align
            members.append((offset, member, field_type.text))
            offset += field_type.width * count
            align = max(align, field_align)
        self.take("}")
        self.take(";")
        offset = (offset + align - 1) // align * align
        self.defined[name] = Type("struct", offset, f"struct {name}", members, alignment=align)
