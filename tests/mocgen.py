"""Write synthetic moc output (string tables, data arrays, meta objects) for every revision.

Written for this test suite (no moc code is used).  The writer emits the
tables in the order moc's generated output has them (the format the public
qtbase headers ``qmetaobject_p.h`` and ``qtmocconstants.h`` describe),
independently of the parser, which only follows offsets: revisions 7 to 12
write the methods, their revisions, the parameter blocks, the properties (with the Qt 5 notify
and revision arrays), the enumerators and the constructors; revision 13
writes the class infos, properties, enumerators (headers, then key data),
methods and constructors (headers, then parameter blocks with the revision
in front).  :class:`ImageBuilder` lays classes out in a memory image the way
a linker would (read-only data, relocated data, code, extern symbols).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from qt_meta.core import constants as C
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metaobject import Layout
from qt_meta.core.symbols import EXTERNAL, IMPORT_SLOT, Symbol, SymbolTable

ACCESS = {"private": 0, "protected": 1, "public": 2}


@dataclass
class FMethod:
    name: str
    ret: str = "void"
    params: Sequence[Tuple[str, str]] = ()
    access: str = "public"
    tag: str = ""
    cloned: bool = False
    revision: int = 0
    const: bool = False
    scriptable: bool = False
    compat: bool = False


@dataclass
class FProperty:
    name: str
    type: str
    flags: int = C.PROP_READABLE | C.PROP_WRITABLE | C.PROP_DESIGNABLE | C.PROP_SCRIPTABLE | C.PROP_STORED
    notify: Optional[str] = None
    notify_unresolved: Optional[str] = None
    revision: int = 0


@dataclass
class FEnum:
    name: str
    keys: Sequence[Tuple[str, int]]
    enum_name: Optional[str] = None
    flag: bool = False
    scoped: bool = False
    wide: bool = False


@dataclass
class FClass:
    name: str
    signals: Sequence[FMethod] = ()
    slots: Sequence[FMethod] = ()
    methods: Sequence[FMethod] = ()
    constructors: Sequence[FMethod] = ()
    properties: Sequence[FProperty] = ()
    enums: Sequence[FEnum] = ()
    infos: Sequence[Tuple[str, str]] = ()
    flags: int = 0


def sample_class(name: str = "Counter") -> FClass:
    """A class with one of everything (used by many tests)."""
    return FClass(
        name,
        signals=[FMethod("valueChanged", params=[("int", "newValue")]),
                 FMethod("labelChanged", params=[("QString", "label")]),
                 FMethod("changed")],
        slots=[FMethod("setValue", params=[("int", "value")]),
               FMethod("setLabel", params=[("QString", "label")], access="protected"),
               FMethod("reset", access="private", tag="Q_NOREPLY")],
        methods=[FMethod("add", "int", [("int", "a"), ("int", "b")], const=True),
                 FMethod("add", "int", [("int", "a")], const=True, cloned=True),
                 FMethod("tagged", "Counter*", [("fx::Channel", "channel")], revision=3)],
        constructors=[FMethod("", "", [("QObject*", "parent")]), FMethod("", "", [], cloned=True)],
        properties=[FProperty("value", "int", notify="valueChanged",
                              flags=C.PROP_READABLE | C.PROP_WRITABLE | C.PROP_STD_CPP_SET | C.PROP_DESIGNABLE |
                              C.PROP_SCRIPTABLE | C.PROP_STORED),
                    FProperty("label", "QString", notify_unresolved="objectNameChanged", revision=2),
                    FProperty("mode", "Mode", flags=C.PROP_READABLE | C.PROP_ENUM_OR_FLAG | C.PROP_DESIGNABLE)],
        enums=[FEnum("Mode", [("Off", 0), ("On", 1), ("Broken", 0xFFFFFFFF)]),
               FEnum("Options", [("None", 0), ("Wrap", 1), ("Clamp", 2)], enum_name="Option", flag=True)],
        infos=[("Author", 'test "suite"')],
    )


class MocWriter:
    """Builds the string list and the data array of one class for ``revision``."""

    def __init__(self, revision: int) -> None:
        self.revision = revision
        self.qt5 = revision <= 8
        table = C.METATYPES_QT5 if self.qt5 else C.METATYPES_QT6
        self.builtin = {name: type_id for type_id, name in table.items() if name and type_id != 0}
        self.strings: List[str] = []
        self.escaped_sizes: Dict[int, int] = {}

    def stridx(self, text: str) -> int:
        if text not in self.strings:
            self.strings.append(text)
        return self.strings.index(text)

    def type_info(self, name: str) -> int:
        if name in self.builtin:
            return self.builtin[name]
        return C.IS_UNRESOLVED_TYPE | self.stridx(name)

    def _register(self, cls: FClass) -> None:
        self.stridx(cls.name)
        for key, value in cls.infos:
            self.stridx(key)
            self.stridx(value)
        for method in list(cls.signals) + list(cls.slots) + list(cls.methods) + list(cls.constructors):
            self.stridx(method.name if method.name else cls.name.rsplit("::", 1)[-1])
            if method.ret not in self.builtin:
                self.stridx(method.ret)
            self.stridx(method.tag)
            for ptype, pname in method.params:
                if ptype not in self.builtin:
                    self.stridx(ptype)
                self.stridx(pname)
        for prop in cls.properties:
            self.stridx(prop.name)
            if prop.type not in self.builtin:
                self.stridx(prop.type)
        for enum in cls.enums:
            self.stridx(enum.name)
            if enum.enum_name:
                self.stridx(enum.enum_name)
            for key, _value in enum.keys:
                self.stridx(key)

    def _method_flags(self, method: FMethod, kind: int) -> int:
        flags = kind | ACCESS[method.access]
        if method.compat:
            flags |= C.METHOD_COMPATIBILITY
        if method.cloned:
            flags |= C.METHOD_CLONED
        if method.scriptable:
            flags |= C.METHOD_SCRIPTABLE
        if method.revision:
            flags |= C.METHOD_REVISIONED
        if method.const and self.revision >= 10:
            flags |= C.METHOD_IS_CONST
        return flags

    def _enum_flags(self, enum: FEnum) -> int:
        flags = C.ENUM_IS_FLAG if enum.flag else 0
        if enum.scoped:
            flags |= C.ENUM_IS_SCOPED
        if enum.wide and self.revision >= 13:
            flags |= C.ENUM_IS_64BIT
        return flags

    def _params(self, cls: FClass, method: FMethod, constructor: bool) -> List[int]:
        if constructor:
            ret = 0 if self.revision >= 13 else C.IS_UNRESOLVED_TYPE | self.stridx("")
        else:
            ret = self.type_info(method.ret)
        return [ret] + [self.type_info(t) for t, _n in method.params] + [self.stridx(n) for _t, n in method.params]

    def build(self, cls: FClass) -> Tuple[List[str], List[int]]:
        self._register(cls)
        if self.revision >= 13:
            return self.strings, self._build13(cls)
        return self.strings, self._build_classic(cls)

    def _property_entry(self, cls: FClass, prop: FProperty, signals: Sequence[FMethod]) -> List[int]:
        flags = prop.flags
        if self.qt5:
            if prop.notify or prop.notify_unresolved:
                flags |= C.PROP_NOTIFY
            if prop.revision:
                flags |= C.PROP_REVISIONED
            return [self.stridx(prop.name), self.type_info(prop.type), flags]
        notify = 0xFFFFFFFF
        if prop.notify:
            notify = [s.name for s in signals].index(prop.notify)
        elif prop.notify_unresolved:
            notify = self.stridx(prop.notify_unresolved) | C.IS_UNRESOLVED_SIGNAL
        return [self.stridx(prop.name), self.type_info(prop.type), flags, notify, prop.revision]

    def _build_classic(self, cls: FClass) -> List[int]:
        rev = self.revision
        msize = 5 if rev < 9 else 6
        psize = 3 if rev < 9 else 5
        esize = 4 if rev < 8 else 5
        functions = list(cls.signals) + list(cls.slots) + list(cls.methods)
        revisioned = any(f.revision for f in functions)
        index = C.HEADER_SIZE
        ci_offset = index if cls.infos else 0
        index += 2 * len(cls.infos)
        m_offset = index if functions else 0
        index += msize * len(functions) + (len(functions) if revisioned else 0)
        params_index = index
        blocks = [1 + 2 * len(f.params) for f in functions + list(cls.constructors)]
        index += sum(blocks)
        p_offset = index if cls.properties else 0
        notifies = rev < 9 and any(p.notify or p.notify_unresolved for p in cls.properties)
        prop_revisions = rev < 9 and any(p.revision for p in cls.properties)
        index += psize * len(cls.properties) + (len(cls.properties) if notifies else 0) + \
            (len(cls.properties) if prop_revisions else 0)
        e_offset = index if cls.enums else 0
        enum_data = index + esize * len(cls.enums)
        index = enum_data + sum(2 * len(e.keys) for e in cls.enums)
        c_offset = index if cls.constructors else 0
        data = [rev, self.stridx(cls.name), len(cls.infos), ci_offset, len(functions), m_offset,
                len(cls.properties), p_offset, len(cls.enums), e_offset, len(cls.constructors), c_offset,
                cls.flags, len(cls.signals)]
        for key, value in cls.infos:
            data += [self.stridx(key), self.stridx(value)]
        param_offsets = []
        position = params_index
        for block in blocks:
            param_offsets.append(position)
            position += block
        metatype = len(cls.properties) + (len(cls.enums) if rev >= 12 else 0) + (1 if rev >= 10 else 0)
        kinds = [C.METHOD_SIGNAL] * len(cls.signals) + [C.METHOD_SLOT] * len(cls.slots) + \
            [C.METHOD_METHOD] * len(cls.methods)
        for number, (method, kind) in enumerate(zip(functions, kinds)):
            entry = [self.stridx(method.name), len(method.params), param_offsets[number], self.stridx(method.tag),
                     self._method_flags(method, kind)]
            if msize == 6:
                entry.append(metatype)
                metatype += 1 + len(method.params)
            data += entry
        if revisioned:
            data += [f.revision for f in functions]
        for number, method in enumerate(functions):
            data += self._params(cls, method, False)
        for method in cls.constructors:
            data += self._params(cls, method, True)
        for prop in cls.properties:
            data += self._property_entry(cls, prop, cls.signals)
        if notifies:
            for prop in cls.properties:
                if prop.notify:
                    data.append([s.name for s in cls.signals].index(prop.notify))
                elif prop.notify_unresolved:
                    data.append(self.stridx(prop.notify_unresolved) | C.IS_UNRESOLVED_SIGNAL)
                else:
                    data.append(0)
        if prop_revisions:
            data += [p.revision for p in cls.properties]
        position = enum_data
        for enum in cls.enums:
            entry = [self.stridx(enum.name)]
            if rev >= 8:
                entry.append(self.stridx(enum.enum_name or enum.name))
            entry += [self._enum_flags(enum), len(enum.keys), position]
            data += entry
            position += 2 * len(enum.keys)
        for enum in cls.enums:
            for key, value in enum.keys:
                data += [self.stridx(key), value & 0xFFFFFFFF]
        for number, method in enumerate(cls.constructors):
            entry = [self.stridx(cls.name.rsplit("::", 1)[-1]), len(method.params),
                     param_offsets[len(functions) + number], self.stridx(method.tag),
                     self._method_flags(method, C.METHOD_CONSTRUCTOR)]
            if msize == 6:
                entry.append(metatype)
                metatype += len(method.params)
            data += entry
        data.append(0)
        return data

    def _build13(self, cls: FClass) -> List[int]:
        functions = list(cls.signals) + list(cls.slots) + list(cls.methods)
        kinds = [C.METHOD_SIGNAL] * len(cls.signals) + [C.METHOD_SLOT] * len(cls.slots) + \
            [C.METHOD_METHOD] * len(cls.methods)
        data = [0] * C.HEADER_SIZE
        offset = C.HEADER_SIZE
        data[2] = len(cls.infos)
        data[3] = offset if cls.infos else 0
        for key, value in cls.infos:
            data += [self.stridx(key), self.stridx(value)]
        offset = len(data)
        data[6] = len(cls.properties)
        data[7] = offset if cls.properties else 0
        for prop in cls.properties:
            data += self._property_entry(cls, prop, cls.signals)
        offset = len(data)
        data[8] = len(cls.enums)
        data[9] = offset if cls.enums else 0
        payload = offset + 5 * len(cls.enums)
        payloads: List[int] = []
        for enum in cls.enums:
            wide = enum.wide
            data += [self.stridx(enum.name), self.stridx(enum.enum_name or enum.name), self._enum_flags(enum),
                     len(enum.keys), payload + len(payloads)]
            for key, value in enum.keys:
                payloads += [self.stridx(key), value & 0xFFFFFFFF]
            if wide:
                payloads += [(value >> 32) & 0xFFFFFFFF for _key, value in enum.keys]
        data += payloads
        metatype = len(cls.properties) + len(cls.enums) + 1

        def methods_block(items, kinds_, constructor: bool) -> Tuple[int, List[int]]:
            nonlocal metatype
            start = len(data)
            headers = []
            blocks = []
            position = start + 6 * len(items)
            for method, kind in zip(items, kinds_):
                block = ([method.revision] if method.revision else []) + self._params(cls, method, constructor)
                params_at = position + (1 if method.revision else 0)
                name = cls.name.rsplit("::", 1)[-1] if constructor else method.name
                headers += [self.stridx(name) if not constructor else 0, len(method.params), params_at,
                            self.stridx(method.tag), self._method_flags(method, kind), metatype]
                metatype += (0 if constructor else 1) + len(method.params)
                blocks += block
                position += len(block)
            return start, headers + blocks

        start, words = methods_block(functions, kinds, False)
        data[4] = len(functions)
        data[5] = start if functions else 0
        data += words
        start, words = methods_block(cls.constructors, [C.METHOD_CONSTRUCTOR] * len(cls.constructors), True)
        data[10] = len(cls.constructors)
        data[11] = start if cls.constructors else 0
        data += words
        data[0] = 13
        data[1] = self.stridx(cls.name)
        data[12] = cls.flags
        data[13] = len(cls.signals)
        data.append(0)
        return data


def string_table(strings: Sequence[str], qt5: bool, ptrsize: int, big_endian: bool,
                 sizes: Optional[Dict[int, int]] = None) -> bytes:
    """The bytes of a string table (Qt 5 ``QByteArrayData`` headers or Qt 6 offsets/sizes)."""
    order = ">" if big_endian else "<"
    raws = [s.encode("utf-8") for s in strings]
    sizes = sizes or {}
    if qt5:
        entry = 24 if ptrsize == 8 else 16
        head = entry * len(raws)
        out = bytearray()
        position = 0
        for index, raw in enumerate(raws):
            offset = head + position - index * entry
            out += struct.pack(order + "iiI", -1, sizes.get(index, len(raw)), 0)
            out += (b"\0\0\0\0" + struct.pack(order + "q", offset)) if ptrsize == 8 else struct.pack(order + "i", offset)
            position += len(raw) + 1
        return bytes(out) + b"".join(raw + b"\0" for raw in raws)
    head = 8 * len(raws)
    out = bytearray()
    position = 0
    for index, raw in enumerate(raws):
        out += struct.pack(order + "II", head + position, sizes.get(index, len(raw)))
        position += len(raw) + 1
    return bytes(out) + b"".join(raw + b"\0" for raw in raws)


@dataclass
class Placed:
    """Where :class:`ImageBuilder` put a class."""

    name: str
    record: int
    stringdata: int
    data: int
    static_metacall: int
    revision: int
    layout: Layout
    data_words: List[int] = field(default_factory=list)


class ImageBuilder:
    """Lays out classes like a linked binary: .rodata (tables), .data (records), .text, extern symbols."""

    def __init__(self, *, ptrsize: int = 8, big_endian: bool = False, base: int = 0x10000) -> None:
        self.ptrsize = ptrsize
        self.big = big_endian
        self.order = ">" if big_endian else "<"
        self.rodata_base = base
        self.data_base = base + 0x40000
        self.text_base = base + 0x80000
        self.extern_base = base + 0xC0000
        self.rodata = bytearray()
        self.data = bytearray()
        self.text = bytearray(b"\xc3" * 16)
        self.externs: Dict[str, int] = {}
        self.slots: Dict[str, int] = {}
        self.placed: List[Placed] = []
        self.symbols: List[Symbol] = []
        self.patches: List[Tuple[int, int]] = []

    def _align(self, buf: bytearray, alignment: int) -> None:
        while len(buf) % alignment:
            buf.append(0)

    def ptr(self, value: int) -> bytes:
        return struct.pack(self.order + ("Q" if self.ptrsize == 8 else "I"), value)

    def extern(self, name: str) -> int:
        """An extern placeholder named ``name`` (an undefined symbol, as Binary Ninja maps them)."""
        if name not in self.externs:
            self.externs[name] = self.extern_base + self.ptrsize * len(self.externs)
            self.symbols.append(Symbol(self.externs[name], name, EXTERNAL))
        return self.externs[name]

    def import_slot(self, name: str) -> int:
        """A pointer-sized import slot named ``name`` in .data (an IAT/GOT entry)."""
        if name not in self.slots:
            self._align(self.data, self.ptrsize)
            self.slots[name] = self.data_base + len(self.data)
            self.data += self.ptr(0)
            self.symbols.append(Symbol(self.slots[name], name, IMPORT_SLOT))
        return self.slots[name]

    def code(self, blob: bytes) -> int:
        """Place ``blob`` in .text (16-byte aligned); returns its address."""
        self._align(self.text, 16)
        addr = self.text_base + len(self.text)
        self.text += blob
        return addr

    def getter(self, target: int, *, load: bool = False) -> int:
        """An x86-64 getter: ``lea rax, [rip+target]; ret`` (or ``mov rax, [rip+target]`` with ``load``)."""
        self._align(self.text, 16)
        addr = self.text_base + len(self.text)
        rel = target - (addr + 7)
        return self.code(bytes([0x48, 0x8B if load else 0x8D, 0x05]) + struct.pack("<i", rel) + b"\xc3")

    def add_class(self, cls: FClass, revision: int, layout: Optional[Layout] = None, *, superdata: int = 0,
                  getter: int = 0, static_metacall: Optional[bool] = None, related: Sequence[Tuple[int, int]] = (),
                  sizes: Optional[Dict[int, int]] = None, writable: bool = True) -> Placed:
        layout = layout or (Layout.QT5 if revision <= 8 else Layout.QT6)
        writer = MocWriter(revision)
        strings, words = writer.build(cls)
        self._align(self.rodata, 8)
        stringdata = self.rodata_base + len(self.rodata)
        self.rodata += string_table(strings, layout is Layout.QT5, self.ptrsize, self.big, sizes)
        self._align(self.rodata, 8)
        data_addr = self.rodata_base + len(self.rodata)
        self.rodata += struct.pack(f"{self.order}{len(words)}I", *words)
        has_metacall = static_metacall if static_metacall is not None else bool(
            cls.signals or cls.slots or cls.methods or cls.properties or cls.constructors)
        metacall = self.code(b"\x55\xc3") if has_metacall else 0
        related_addr = 0
        if related:
            self._align(self.data, self.ptrsize)
            related_addr = self.data_base + len(self.data)
            for direct, getter_fn in related:
                self.data += self.ptr(direct)
                if layout is Layout.QT6_INDIRECT:
                    self.data += self.ptr(getter_fn)
            self.data += self.ptr(0) * (2 if layout is Layout.QT6_INDIRECT else 1)
        self._align(self.data, 16)
        record = self.data_base + len(self.data)
        if layout is Layout.QT6_INDIRECT:
            fields = [superdata, getter]
        else:
            fields = [superdata]
        fields += [stringdata, data_addr, metacall, related_addr]
        if layout is not Layout.QT5:
            fields.append(0)  # metaTypes (none in the synthetic image)
        fields.append(0)  # extradata
        for value in fields:
            self.data += self.ptr(value)
        placed = Placed(cls.name, record, stringdata, data_addr, metacall, revision, layout, words)
        self.placed.append(placed)
        return placed

    def set_pointer(self, addr: int, value: int) -> None:
        """Patch the pointer at ``addr`` (in .data) to ``value``."""
        offset = addr - self.data_base
        self.data[offset:offset + self.ptrsize] = self.ptr(value)

    def image(self, *, writable_data: bool = True) -> MemoryImage:
        regions = [Region(self.rodata_base, bytes(self.rodata), ".rodata", True, False, False),
                   Region(self.data_base, bytes(self.data), ".data", True, writable_data, False),
                   Region(self.text_base, bytes(self.text), ".text", True, False, True)]
        if self.externs:
            size = self.ptrsize * len(self.externs)
            regions.append(Region(self.extern_base, bytes(size), "extern", True, False, False))
        return MemoryImage(regions, ptrsize=self.ptrsize, big_endian=self.big)

    def symbol_table(self) -> SymbolTable:
        return SymbolTable(self.symbols)
