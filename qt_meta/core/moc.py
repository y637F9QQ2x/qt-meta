"""Parse the ``uint`` data array moc emits (``qt_meta_data_<Class>``), revisions 7 to 13.

The array starts with the 14-int ``QMetaObjectPrivate`` header (revision,
class name, then count/offset pairs for the class infos, methods, properties,
enumerators and constructors, the meta-object flags and the signal count).
Every table is reached through its offset, so the parser does not depend on
the order moc wrote the tables in (revision 13 writes them in a different
order than earlier revisions).  Entry sizes per revision:

==============  ===========  ===========================================
table           revisions    ints per entry
==============  ===========  ===========================================
class info      all          2: key, value
method          7, 8         5: name, argc, parameters, tag, flags
method          9 - 13       6: ... flags, metatype offset
property        7, 8         3: name, type, flags (+ notify/revision arrays)
property        9 - 13       5: name, type, flags, notify id, revision
enumerator      7            4: name, flags, key count, key data
enumerator      8 - 13       5: name, enum name, flags, key count, key data
==============  ===========  ===========================================

A method's parameter block is the return type, the parameter types and the
parameter names (string indices).  A type is a built-in ``QMetaType`` id or
``0x80000000 | <string index>`` of the type name.  Method revisions live in an
array after the method table (revisions 7 to 12) or just before the
parameter block (revision 13).  64-bit enum values (revision 13) keep their
high halves after the key/value pairs.

moc never shares ints between two pieces (tables, parameter blocks, key
data), so all pieces together fit in the array.  The parser charges every
piece against the mapped ints before reading it, which bounds the work on a
corrupt array whose pieces overlap (for example every method pointing at
one parameter block) by the size of the mapped memory.  The characters of
the strings one array refers to are capped too (:data:`MAX_REFERENCED_CHARS`),
since every reference to a string shares its decoded text but the
signatures, declarations and reports built from them do not.  An optional
:class:`budget.WorkBudget` shared by one analysis is charged the same ints
and characters, which bounds the work over every array the analysis decodes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from . import constants as C
from .budget import WorkBudget
from .errors import LimitError, ParseError
from .memory import MemoryImage
from .strings import StringTable

__all__ = ["Argument", "ClassInfo", "EnumKey", "Enumerator", "MAX_ARGC", "MAX_COUNT", "MAX_DATA_UINTS",
           "MAX_REFERENCED_CHARS", "Method", "MocData", "Property", "TypeInfo", "parse_moc_data", "read_header"]

MAX_DATA_UINTS = 1 << 20
MAX_COUNT = 1 << 16
MAX_ARGC = 128
#: Characters the strings of one data array may add up to, counted per reference (a real class
#: refers to well under 1 MiB).
MAX_REFERENCED_CHARS = 1 << 24


@dataclass(frozen=True)
class TypeInfo:
    """A type in the data array: a built-in metatype id or the name of an unresolved type."""

    raw: int
    name: str

    @property
    def builtin(self) -> bool:
        return not self.raw & C.IS_UNRESOLVED_TYPE

    @property
    def is_void(self) -> bool:
        return self.name == "void"


@dataclass(frozen=True)
class Argument:
    type: TypeInfo
    name: str


@dataclass(frozen=True)
class Method:
    """A signal, slot, invokable method or invokable constructor."""

    index: int
    kind: str
    name: str
    return_type: Optional[TypeInfo]
    arguments: Tuple[Argument, ...]
    tag: str
    flags: int
    revision: int
    handle: int
    parameters: int
    metatype_offset: Optional[int] = None

    @property
    def access(self) -> str:
        return C.METHOD_ACCESS[self.flags & C.ACCESS_MASK]

    @property
    def cloned(self) -> bool:
        return bool(self.flags & C.METHOD_CLONED)

    @property
    def scriptable(self) -> bool:
        return bool(self.flags & C.METHOD_SCRIPTABLE)

    @property
    def compatibility(self) -> bool:
        return bool(self.flags & C.METHOD_COMPATIBILITY)

    @property
    def revisioned(self) -> bool:
        return bool(self.flags & C.METHOD_REVISIONED)

    @property
    def is_const(self) -> bool:
        return bool(self.flags & C.METHOD_IS_CONST)

    @property
    def signature(self) -> str:
        """The normalized signature Qt stores and connects by: ``name(type1,type2)``."""
        return f"{self.name}({','.join(arg.type.name for arg in self.arguments)})"

    @property
    def return_name(self) -> str:
        return self.return_type.name if self.return_type is not None else ""

    def declaration(self, class_name: str = "") -> str:
        """A C++ declaration: ``void valueChanged(int newValue)`` (constructors take the class name)."""
        params = ", ".join(f"{arg.type.name} {arg.name}".rstrip() for arg in self.arguments)
        if self.kind == "constructor":
            short = class_name.rsplit("::", 1)[-1] if class_name else self.name
            return f"{short}({params})"
        text = f"{self.return_name or 'void'} {self.name}({params})"
        return text + " const" if self.is_const else text


@dataclass(frozen=True)
class Property:
    index: int
    name: str
    type: TypeInfo
    flags: int
    notify: Optional[int]
    notify_name: Optional[str]
    revision: int
    handle: int

    def has(self, flag: int) -> bool:
        return bool(self.flags & flag)


@dataclass(frozen=True)
class EnumKey:
    name: str
    value: int


@dataclass(frozen=True)
class Enumerator:
    """An enum or flag type (``name``); ``enum_name`` is the underlying enum of a flag type."""

    index: int
    name: str
    enum_name: str
    flags: int
    keys: Tuple[EnumKey, ...]
    handle: int
    data: int

    @property
    def is_flag(self) -> bool:
        return bool(self.flags & C.ENUM_IS_FLAG)

    @property
    def is_scoped(self) -> bool:
        return bool(self.flags & C.ENUM_IS_SCOPED)

    @property
    def is_64bit(self) -> bool:
        return bool(self.flags & C.ENUM_IS_64BIT)

    def signed_value(self, key: EnumKey) -> int:
        """The value as C++ sees it: 32-bit values of plain enums are signed."""
        if self.is_64bit or self.is_flag or key.value < 0x80000000:
            return key.value
        return key.value - (1 << 32)


@dataclass(frozen=True)
class ClassInfo:
    """A ``Q_CLASSINFO`` pair; ``name_index`` and ``value_index`` are its strings' indices in the string table."""

    name: str
    value: str
    name_index: Optional[int] = None
    value_index: Optional[int] = None


@dataclass(frozen=True)
class MocData:
    """A decoded data array at ``address``; ``length`` counts its ints including the end marker."""

    address: int
    revision: int
    class_name: str
    flags: int
    signal_count: int
    class_infos: Tuple[ClassInfo, ...]
    methods: Tuple[Method, ...]
    constructors: Tuple[Method, ...]
    properties: Tuple[Property, ...]
    enumerators: Tuple[Enumerator, ...]
    header: Tuple[int, ...]
    length: int
    warnings: Tuple[str, ...] = ()

    @property
    def signals(self) -> Tuple[Method, ...]:
        return tuple(m for m in self.methods if m.kind == "signal")

    @property
    def slots(self) -> Tuple[Method, ...]:
        return tuple(m for m in self.methods if m.kind == "slot")

    @property
    def invokables(self) -> Tuple[Method, ...]:
        return tuple(m for m in self.methods if m.kind == "method")

    @property
    def method_entry_size(self) -> int:
        return 5 if self.revision < 9 else 6

    @property
    def property_entry_size(self) -> int:
        return 3 if self.revision < 9 else 5

    @property
    def enum_entry_size(self) -> int:
        return 4 if self.revision < 8 else 5

    @property
    def size(self) -> int:
        return 4 * self.length

    def method(self, index: int) -> Optional[Method]:
        return self.methods[index] if 0 <= index < len(self.methods) else None


class _Uints:
    """Bounds-checked indexed access to the ``uint`` array; remembers the highest index read."""

    def __init__(self, image: MemoryImage, address: int, limit: int) -> None:
        if address % 4:
            raise ParseError("data array is not 4-byte aligned", address)
        self.blob = image.view(address, 4 * limit)
        self.count = len(self.blob) // 4
        self.address = address
        self.high = -1
        self.order = image.order
        self.unpack = struct.Struct(image.order + "I").unpack_from

    def __getitem__(self, index: int) -> int:
        if not 0 <= index < self.count:
            raise ParseError(f"data index {index} is outside the mapped array", self.address)
        if index > self.high:
            self.high = index
        return self.unpack(self.blob, 4 * index)[0]

    def run(self, start: int, count: int) -> Tuple[int, ...]:
        if count < 0 or start < 0 or start + count > self.count:
            raise ParseError(f"data range {start}+{count} is outside the mapped array", self.address)
        if not count:
            return ()
        if start + count - 1 > self.high:
            self.high = start + count - 1
        return struct.unpack_from(f"{self.order}{count}I", self.blob, 4 * start)


def read_header(image: MemoryImage, address: int) -> Tuple[int, ...]:
    """The 14 header ints of the data array at ``address``."""
    return image.u32s(address, C.HEADER_SIZE)


class _Parser:
    def __init__(self, image: MemoryImage, address: int, strings: StringTable, strict: bool,
                 allow_newer: bool, work: Optional[WorkBudget] = None) -> None:
        self.data = _Uints(image, address, MAX_DATA_UINTS)
        self.address = address
        self.strings = strings
        self.strict = strict
        self.work = work
        self.chars = MAX_REFERENCED_CHARS
        self.warnings: List[str] = []
        self.revision_array = 0
        header = self.data.run(0, C.HEADER_SIZE)
        self.header = header
        revision = header[0]
        if revision < C.MIN_REVISION:
            raise ParseError(f"moc revision {revision} is older than Qt 5", address)
        if revision > C.MAX_KNOWN_REVISION:
            if not allow_newer:
                raise ParseError(f"moc revision {revision} is newer than Qt 6.9", address)
            self.warnings.append(f"moc revision {revision} is newer than the known revisions; it was read as "
                                 f"revision {C.MAX_KNOWN_REVISION}")
        self.revision = revision
        self.layout_revision = min(revision, C.MAX_KNOWN_REVISION)
        self.budget = self.data.count - C.HEADER_SIZE

    # ------------------------------------------------------------------ helpers

    def charge(self, ints: int, what: str) -> None:
        """Account for a piece of ``ints`` ints; the pieces of a moc array never share ints."""
        self.budget -= ints
        if self.budget < 0:
            raise ParseError(f"the {what} do not fit in the mapped array (the tables overlap)", self.address)
        if self.work is not None:
            self.work.take("ints", ints, self.address)

    def string(self, index: int) -> str:
        """String ``index``, counted against the characters one array may refer to."""
        text = self.strings.get(index)
        self.chars -= len(text)
        if self.chars < 0:
            raise LimitError("the strings the data array refers to exceed 16 MiB", self.address)
        if self.work is not None:
            self.work.take("chars", len(text), self.address)
        return text

    def class_info(self, offset: int) -> ClassInfo:
        """The class info whose name and value string indices are the ints at ``offset``."""
        name_index, value_index = self.data[offset], self.data[offset + 1]
        return ClassInfo(self.string(name_index), self.string(value_index), name_index, value_index)

    def type_info(self, raw: int) -> TypeInfo:
        if raw & C.IS_UNRESOLVED_TYPE:
            return TypeInfo(raw, self.string(raw & C.TYPE_NAME_INDEX_MASK))
        if self.strict and not C.is_builtin_id(raw, self.layout_revision):
            raise ParseError(f"type id {raw:#x} is neither built in nor a type name", self.address)
        return TypeInfo(raw, C.type_name(raw, self.layout_revision))

    def table(self, count: int, offset: int, entry: int, what: str) -> None:
        if count > MAX_COUNT:
            raise LimitError(f"{count} {what}", self.address)
        if count == 0:
            if offset and self.strict:
                raise ParseError(f"empty {what} table has offset {offset}", self.address)
            return
        if offset < C.HEADER_SIZE:
            raise ParseError(f"{what} table at offset {offset} overlaps the header", self.address)
        if offset + count * entry > self.data.count:
            raise ParseError(f"{what} table runs past the mapped array", self.address)

    # ------------------------------------------------------------------ tables

    def parse(self) -> MocData:
        (revision, class_index, ci_count, ci_offset, m_count, m_offset, p_count, p_offset, e_count, e_offset,
         c_count, c_offset, flags, signal_count) = self.header
        rev = self.layout_revision
        class_name = self.string(class_index)
        if self.strict and flags & ~0x0F:
            raise ParseError(f"unknown meta-object flags {flags:#x}", self.address)
        if signal_count > m_count:
            raise ParseError(f"{signal_count} signals but only {m_count} methods", self.address)
        method_size = 5 if rev < 9 else 6
        self.table(ci_count, ci_offset, 2, "class info")
        self.table(m_count, m_offset, method_size, "method")
        self.table(p_count, p_offset, 3 if rev < 9 else 5, "property")
        self.table(e_count, e_offset, 4 if rev < 8 else 5, "enumerator")
        self.table(c_count, c_offset, method_size, "constructor")
        self.charge(2 * ci_count, "class infos")
        infos = tuple(self.class_info(ci_offset + 2 * i) for i in range(ci_count))
        methods = self.methods(m_count, m_offset, signal_count)
        constructors = self.constructors(c_count, c_offset)
        properties = self.properties(p_count, p_offset, signal_count)
        enumerators = self.enumerators(e_count, e_offset)
        end = self.data.high + 1
        if end < self.data.count and self.data[end] == 0:
            length = end + 1
        else:
            if self.strict:
                raise ParseError("the data array does not end with the end-of-data marker", self.address)
            self.warnings.append("the data array has no end-of-data marker after its last table")
            length = end
        return MocData(self.address, revision, class_name, flags, signal_count, infos, methods, constructors,
                       properties, enumerators, self.header, length, tuple(self.warnings))

    def function(self, index: int, handle: int, size: int, expect_constructor: bool) -> Method:
        rev = self.layout_revision
        fields = self.data.run(handle, size)
        name_index, argc, parameters, tag_index, flags = fields[:5]
        metatype_offset = fields[5] if size == 6 else None
        kind = flags & C.METHOD_TYPE_MASK
        if (kind == C.METHOD_CONSTRUCTOR) != expect_constructor:
            what = "constructor table holds a non-constructor" if expect_constructor else \
                "method table holds a constructor"
            raise ParseError(what, self.address)
        allowed = 0x1FF if rev >= 10 else 0xFF
        if flags & ~allowed:
            raise ParseError(f"unknown method flags {flags:#x}", self.address)
        if argc > MAX_ARGC:
            raise LimitError(f"method with {argc} parameters", self.address)
        if parameters < C.HEADER_SIZE:
            raise ParseError(f"parameter block at {parameters} overlaps the header", self.address)
        if rev >= 13 and flags & C.METHOD_REVISIONED and parameters - 1 < C.HEADER_SIZE:
            raise ParseError(f"the revision before the parameter block at {parameters} overlaps the header",
                             self.address)
        self.charge(1 + 2 * argc + (1 if rev >= 13 and flags & C.METHOD_REVISIONED else 0), "parameter blocks")
        types = self.data.run(parameters, 1 + argc)
        names = self.data.run(parameters + 1 + argc, argc)
        return_type = None if expect_constructor else self.type_info(types[0])
        if expect_constructor and types[0] & C.IS_UNRESOLVED_TYPE:
            self.string(types[0] & C.TYPE_NAME_INDEX_MASK)
        arguments = tuple(Argument(self.type_info(types[1 + i]), self.string(names[i])) for i in range(argc))
        revision = 0
        if flags & C.METHOD_REVISIONED:
            if rev >= 13:
                revision = self.data[parameters - 1]
            elif not expect_constructor:
                revision = self.data[self.revision_array + index]
        name = self.string(name_index)
        return Method(index, C.METHOD_KINDS[kind], name, return_type, arguments, self.string(tag_index), flags,
                      revision, handle, parameters, metatype_offset)

    def methods(self, count: int, offset: int, signal_count: int) -> Tuple[Method, ...]:
        size = 5 if self.layout_revision < 9 else 6
        self.charge(size * count, "methods")
        self.revision_array = offset + count * size
        flags = [self.data[offset + i * size + 4] for i in range(count)]
        if self.layout_revision < 13 and any(f & C.METHOD_REVISIONED for f in flags):
            self.charge(count, "method revisions")
            self.data.run(self.revision_array, count)
        out = []
        for index in range(count):
            method = self.function(index, offset + index * size, size, False)
            if (index < signal_count) != (method.kind == "signal"):
                if self.strict:
                    raise ParseError("signals are not the first methods", self.address)
                self.warnings.append(f"method {method.signature} is out of the signal order")
            out.append(method)
        return tuple(out)

    def constructors(self, count: int, offset: int) -> Tuple[Method, ...]:
        size = 5 if self.layout_revision < 9 else 6
        self.charge(size * count, "constructors")
        return tuple(self.function(index, offset + index * size, size, True) for index in range(count))

    def properties(self, count: int, offset: int, signal_count: int) -> Tuple[Property, ...]:
        rev = self.layout_revision
        known = C.PROPERTY_FLAGS_QT5 if rev < 9 else C.PROPERTY_FLAGS_QT6
        size = 3 if rev < 9 else 5
        self.charge(size * count, "properties")
        notify_array = revision_array = None
        if rev < 9:
            flags = [self.data[offset + i * 3 + 2] for i in range(count)]
            position = offset + 3 * count
            if any(f & C.PROP_NOTIFY for f in flags):
                notify_array = position
                self.charge(count, "property notify signals")
                self.data.run(position, count)
                position += count
            if any(f & C.PROP_REVISIONED for f in flags):
                revision_array = position
                self.charge(count, "property revisions")
                self.data.run(position, count)
        out = []
        for index in range(count):
            handle = offset + index * size
            name_index, type_raw, flags = self.data.run(handle, 3)
            if self.strict and flags & ~known:
                raise ParseError(f"unknown property flags {flags:#x}", self.address)
            if rev >= 9:
                notify_raw: Optional[int] = self.data[handle + 3]
                revision = self.data[handle + 4]
                if notify_raw == 0xFFFFFFFF:
                    notify_raw = None
            else:
                notify_raw = self.data[notify_array + index] if notify_array is not None and \
                    flags & C.PROP_NOTIFY else None
                revision = self.data[revision_array + index] if revision_array is not None and \
                    flags & C.PROP_REVISIONED else 0
            notify = notify_name = None
            if notify_raw is not None:
                if notify_raw & C.IS_UNRESOLVED_SIGNAL == C.IS_UNRESOLVED_SIGNAL:
                    notify_name = self.string(notify_raw & ~C.IS_UNRESOLVED_SIGNAL & C.TYPE_NAME_INDEX_MASK)
                elif notify_raw < signal_count:
                    notify = notify_raw
                elif self.strict:
                    raise ParseError(f"notify signal {notify_raw} of property {index} is not a signal",
                                     self.address)
            out.append(Property(index, self.string(name_index), self.type_info(type_raw), flags, notify,
                                notify_name, revision, handle))
        return tuple(out)

    def enumerators(self, count: int, offset: int) -> Tuple[Enumerator, ...]:
        rev = self.layout_revision
        size = 4 if rev < 8 else 5
        allowed = 0x43 if rev >= 13 else 0x03
        self.charge(size * count, "enumerators")
        out = []
        for index in range(count):
            handle = offset + index * size
            if rev < 8:
                name_index, flags, key_count, data = self.data.run(handle, 4)
                enum_index = name_index
            else:
                name_index, enum_index, flags, key_count, data = self.data.run(handle, 5)
            if flags & ~allowed:
                raise ParseError(f"unknown enum flags {flags:#x}", self.address)
            if key_count > MAX_COUNT:
                raise LimitError(f"enum with {key_count} keys", self.address)
            if key_count and data < C.HEADER_SIZE:
                raise ParseError("enum key data overlaps the header", self.address)
            self.charge((3 if flags & C.ENUM_IS_64BIT else 2) * key_count, "enum keys")
            pairs = self.data.run(data, 2 * key_count)
            high = self.data.run(data + 2 * key_count, key_count) if flags & C.ENUM_IS_64BIT else (0,) * key_count
            keys = tuple(EnumKey(self.string(pairs[2 * k]), pairs[2 * k + 1] | (high[k] << 32))
                         for k in range(key_count))
            out.append(Enumerator(index, self.string(name_index), self.string(enum_index), flags, keys, handle,
                                  data))
        return tuple(out)


def parse_moc_data(image: MemoryImage, address: int, strings: StringTable, *, strict: bool = True,
                   allow_newer: bool = False, budget: Optional[WorkBudget] = None) -> MocData:
    """Decode the data array at ``address`` with its string table.

    ``strict`` adds the invariants every moc version keeps (empty tables have
    offset 0, signals come first, only known flag bits, built-in type ids
    below the user-type range, an end-of-data marker); the scanner uses it to
    reject look-alikes.  ``allow_newer`` reads revisions above 13 with the
    revision 13 rules (and says so in :attr:`MocData.warnings`).  ``budget`` (shared by one
    analysis) is charged the ints and the referenced characters of the array.
    """
    return _Parser(image, address, strings, strict, allow_newer, budget).parse()
