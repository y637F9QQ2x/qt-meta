"""Synthetic byte fixtures: the classes of ``tests/fixtures/fixture.h`` laid out like a linked binary.

Each fixture stands for the test program in ``tests/fixtures/`` (written for
this test suite) as one Qt version's moc output describes it and one target's
linker lays it out.  Every byte is generated here: the string tables and data
arrays come from the independent writer in :mod:`mocgen`, and the
``QMetaObject`` records, relocated pointers, import slots, extern placeholders,
the superclass getters of Qt 6 on Windows and the null superclass links that
Qt 5 fills in at start-up on Windows follow the layouts described in
``qt_meta/core/metaobject.py``, ``resolve.py`` and ``getters.py``.  No compiled
binary, Qt code or other third-party data is involved; code regions are zero
bytes except the getter instructions written below.

:func:`build` returns the dictionary :class:`qtfixtures.Fixture` reads: the
regions, the imported symbols a stripped binary keeps (the analysis input)
and ``truth``, the names of what the generator placed (used only to check
results, never as analysis input).
"""

from __future__ import annotations

import base64
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from qt_meta.core import constants as C

from mocgen import FClass, FEnum, FMethod, FProperty, MocWriter, string_table


@dataclass(frozen=True)
class Target:
    """One build of the fixture program: a Qt version (and its moc revision) and a target."""

    qt_version: str
    revision: int
    target: str

    @property
    def windows(self) -> bool:
        return self.target.startswith("pe-")

    @property
    def format(self) -> str:
        return "PE" if self.windows else "ELF"

    @property
    def ptrsize(self) -> int:
        return 4 if self.target.endswith("i686") else 8

    @property
    def big_endian(self) -> bool:
        return self.target.endswith("s390x")

    @property
    def arch(self) -> Optional[str]:
        return {"x86_64": "x86_64", "i686": "x86", "aarch64": "aarch64"}.get(self.target.split("-", 1)[1])

    @property
    def qt5(self) -> bool:
        return self.revision <= 8


TARGETS: Dict[str, Target] = {
    "qt5152-elf-x86_64": Target("5.15.2", 8, "elf-x86_64"),
    "qt5152-elf-i686": Target("5.15.2", 8, "elf-i686"),
    "qt5152-elf-s390x": Target("5.15.2", 8, "elf-s390x"),
    "qt5152-pe-x86_64": Target("5.15.2", 8, "pe-x86_64"),
    "qt624-elf-x86_64": Target("6.2.4", 10, "elf-x86_64"),
    "qt624-pe-i686": Target("6.2.4", 10, "pe-i686"),
    "qt653-elf-x86_64": Target("6.5.3", 11, "elf-x86_64"),
    "qt653-elf-s390x": Target("6.5.3", 11, "elf-s390x"),
    "qt683-elf-x86_64": Target("6.8.3", 12, "elf-x86_64"),
    "qt683-elf-aarch64": Target("6.8.3", 12, "elf-aarch64"),
    "qt693-elf-x86_64": Target("6.9.3", 13, "elf-x86_64"),
    "qt693-elf-i686": Target("6.9.3", 13, "elf-i686"),
    "qt693-pe-x86_64": Target("6.9.3", 13, "pe-x86_64"),
    "qt6121-elf-x86_64": Target("6.12.1", 13, "elf-x86_64"),
}

GADGET = C.PROPERTY_ACCESS_IN_STATIC_METACALL
R, W, RESET, ENUM, STD, CONSTANT = (C.PROP_READABLE, C.PROP_WRITABLE, C.PROP_RESETTABLE, C.PROP_ENUM_OR_FLAG,
                                    C.PROP_STD_CPP_SET, C.PROP_CONSTANT)


def fixture_classes(revision: int) -> List[FClass]:
    """The classes of ``fixture.h`` as moc output of ``revision`` describes them (in placement order).

    Qt 6 stores ``REVISION n`` as a version with an unknown major (``0xFF0n``);
    the 64-bit flag type ``Wides`` exists in the builds of moc revision 13.
    """
    qt5 = revision <= 8
    base = C.PROP_DESIGNABLE | C.PROP_SCRIPTABLE | C.PROP_STORED | (C.PROP_RESOLVE_EDITABLE if qt5 else 0)

    def version(minor: int) -> int:
        return minor if qt5 else 0xFF00 | minor

    enums = [FEnum("Mode", [("Off", 0), ("On", 1), ("Auto", 7)]),
             FEnum("Options", [("NoOption", 0), ("Wrap", 1), ("Clamp", 2), ("Loud", 0x80)], enum_name="Option",
                   flag=True)]
    if revision >= 13:
        enums.append(FEnum("Wides", [("Low", 1), ("High", 1 << 40)], enum_name="Wide", flag=True, scoped=True,
                           wide=True))
    counter = FClass(
        "Counter",
        signals=[FMethod("valueChanged", params=[("int", "newValue")]),
                 FMethod("labelChanged", params=[("QString", "label")]),
                 FMethod("overflow", params=[("int", "value"), ("int", "limit")]),
                 FMethod("levelChanged"),
                 FMethod("secret", params=[("int", "code")])],
        slots=[FMethod("setValue", params=[("int", "value")]),
               FMethod("setLabel", params=[("QString", "label")]),
               FMethod("setMode", params=[("Counter::Mode", "mode")]),
               FMethod("setOptions", params=[("Counter::Options", "options")]),
               FMethod("resetValue"),
               FMethod("increment")],
        methods=[FMethod("add", "int", [("int", "a"), ("int", "b")], const=True),
                 FMethod("add", "int", [("int", "a")], const=True, cloned=True),
                 FMethod("describe", "QString", const=True),
                 FMethod("attach", params=[("fx::Channel", "channel"), ("Point", "where"), ("Counter*", "peer")]),
                 FMethod("revisioned", params=[("qlonglong", "big")], revision=version(2))],
        constructors=[FMethod("", "", [("QObject*", "parent")]), FMethod("", "", [], cloned=True)],
        properties=[FProperty("value", "int", base | R | W | RESET | STD, notify="valueChanged"),
                    FProperty("label", "QString", base | R | W | STD, notify="labelChanged"),
                    FProperty("mode", "Mode", base | R | W | ENUM | STD),
                    FProperty("options", "Options", base | R | W | ENUM | STD),
                    FProperty("step", "int", base | R | W),
                    FProperty("ratio", "double", base | R | CONSTANT),
                    FProperty("level", "int", base | R | W | STD, notify="levelChanged", revision=version(3))],
        enums=enums,
        infos=[("Author", "qt-meta fixture"), ("Version", "1.0")],
    )
    return [
        FClass("fx", enums=[FEnum("Channel", [("Red", 1), ("Green", 2), ("Blue", 4)], scoped=True)], flags=GADGET),
        FClass("Display",
               slots=[FMethod("show", params=[("int", "value")]),
                      FMethod("showText", params=[("QString", "text")]),
                      FMethod("onFinished", params=[("QString", "result")])],
               properties=[FProperty("mode", "Counter::Mode", base | R | W | ENUM)]),
        FClass("fx::Worker",
               signals=[FMethod("finished", params=[("QString", "result")])],
               slots=[FMethod("process", params=[("QVariant", "item"), ("bool", "urgent")]),
                      FMethod("tick", access="protected")],
               properties=[FProperty("channel", "fx::Channel", base | R | W | ENUM)]),
        counter,
        FClass("Point3", properties=[FProperty("z", "int", base | R | W)], flags=GADGET),
        FClass("Point", methods=[FMethod("manhattan", "int", const=True)],
               properties=[FProperty("x", "int", base | R | W), FProperty("y", "int", base | R | W)],
               enums=[FEnum("Kind", [("Cartesian", 0), ("Polar", 1)])], flags=GADGET),
    ]


#: Superclasses and related meta objects of the fixture classes (``QObject`` is imported).
SUPERCLASS = {"Counter": "QObject", "Display": "QObject", "fx::Worker": "Counter", "Point3": "Point"}
RELATED = {"Display": "Counter", "fx::Worker": "fx"}
#: The order of the records in the data sections (the tables follow :func:`fixture_classes`).
RECORD_ORDER = ("fx", "Point", "Display", "fx::Worker", "Counter", "Point3")
#: The SIGNAL()/SLOT() string pairs main.cpp passes to QObject::connect, with their line numbers.
CONNECT_STRINGS = (("2valueChanged(int)", "1show(int)", 13), ("2labelChanged(QString)", "1showText(QString)", 14))

QOBJECT_META = "_ZN7QObject16staticMetaObjectE"
QT_FUNCTIONS = (
    "_ZN11QMetaObject8activateEP7QObjectPKS_iPPv",
    "_ZN7QObject7connectEPKS_PKcS1_S3_N2Qt14ConnectionTypeE",
    "_ZN7QObject11connectImplEPKS_PPvS1_S3_PN9QtPrivate15QSlotObjectBaseEN2Qt14ConnectionTypeEPKiPK11QMetaObject",
    "_ZN7QObject11qt_metacallEN11QMetaObject4CallEiPPv",
    "_ZN7QObject11qt_metacastEPKc",
    "_ZN7QObjectC2EPS_",
    "_ZN7QObjectD2Ev",
)
WINDOWS_IMPORTS = (("KERNEL32.dll", ("DeleteCriticalSection", "EnterCriticalSection", "GetLastError")),
                   ("msvcrt.dll", ("free", "malloc", "memcpy", "strcmp", "strlen")))

# --------------------------------------------------------------------------- names (Itanium C++ ABI)


def _source(part: str) -> str:
    return f"{len(part)}{part}"


def _nested(qualified: str, member: str) -> str:
    return "_ZN" + "".join(_source(p) for p in qualified.split("::") + [member]) + "E"


def _local(name: str) -> str:
    return "_ZL" + _source(name)


def _tag(qualified: str) -> str:
    """The moc tag of revisions 12 and 13: ``ZN2fx6WorkerE``."""
    return "ZN" + "".join(_source(p) for p in qualified.split("::")) + "E"


def static_meta_object(qualified: str) -> str:
    return _nested(qualified, "staticMetaObject")


def static_metacall(qualified: str) -> str:
    return _nested(qualified, "qt_static_metacall") + "P7QObjectN11QMetaObject4CallEiPPv"


def table_names(qualified: str, revision: int) -> Tuple[str, str]:
    """The symbols of the string table and data array (revisions 7 to 12)."""
    if revision <= 10:
        ident = qualified.replace("::", "__")
        return _local(f"qt_meta_stringdata_{ident}"), _local(f"qt_meta_data_{ident}")
    if revision == 11:
        ident = "CLASS" + qualified.replace("::", "SCOPE") + "ENDCLASS"
        return ("_ZN12_GLOBAL__N_1L" + _source(f"qt_meta_stringdata_{ident}") + "E",
                _local(f"qt_meta_data_{ident}"))
    return _local(f"qt_meta_stringdata_{_tag(qualified)}"), _local(f"qt_meta_data_{_tag(qualified)}")


def static_content(qualified: str, namespace: bool) -> str:
    """The symbol of the data array and string table that revision 13 emits as one object."""
    if namespace:
        return _local(f"qt_staticMetaObjectStaticContent_{_tag(qualified)}")
    tag = f"qt_meta_tag_{_tag(qualified)}_t"
    return "_ZN" + "".join(_source(p) for p in qualified.split("::")) + \
        "32qt_staticMetaObjectStaticContentIN12_GLOBAL__N_1" + _source(tag) + "EEE"


def extradata_name(qualified: str, revision: int) -> str:
    if revision <= 10:
        return _local("qt_meta_extradata_" + qualified.replace("::", "__"))
    if revision == 11:
        return _local("qt_meta_extradata_CLASS" + qualified.replace("::", "SCOPE") + "ENDCLASS")
    return _local("qt_meta_extradata_" + _tag(qualified))


def getter_name(target: str) -> str:
    """``QMetaObject::staticMetaObject<&target>()``, the Qt 6 Windows superclass getter."""
    return "_ZN11QMetaObject16staticMetaObjectIL" + target + "EEEPKS_v"


def gadget_getter_name(qualified: str) -> str:
    """``QtPrivate::MetaObjectForType<T>::value()``, the getter of a gadget base class."""
    return "_ZN9QtPrivate17MetaObjectForTypeI" + "".join(_source(p) for p in qualified.split("::")) + "vE5valueEv"


# --------------------------------------------------------------------------- layout


class _Section:
    def __init__(self, name: str, start: int, flags: str, limit: int) -> None:
        self.name = name
        self.start = start
        self.flags = flags
        self.limit = limit
        self.data = bytearray()

    def here(self, alignment: int = 1) -> int:
        while len(self.data) % alignment:
            self.data.append(0)
        return self.start + len(self.data)

    def put(self, blob: bytes, alignment: int = 1) -> int:
        address = self.here(alignment)
        self.data += blob
        if len(self.data) > self.limit:
            raise AssertionError(f"section {self.name} outgrew its {self.limit:#x} bytes")
        return address

    def patch(self, address: int, blob: bytes) -> None:
        offset = address - self.start
        if offset + len(blob) > self.limit:
            raise AssertionError(f"section {self.name} outgrew its {self.limit:#x} bytes")
        if len(self.data) < offset + len(blob):
            self.data += bytes(offset + len(blob) - len(self.data))
        self.data[offset:offset + len(blob)] = blob


#: ``(name, offset from the image base, flags, size limit)``; ``.text`` is zero-filled to its limit.
ELF_SECTIONS = ((".text", 0x2000, "rx", 0x2000), (".rodata", 0x5000, "r", 0x3000),
                (".data.rel.ro", 0x8000, "rw", 0x1000), (".got", 0x9000, "rw", 0x200), (".data", 0x9400, "rw", 0x400),
                (".bss", 0x9800, "rw", 0x40), ("extern", 0x19000, "r", 0x400))
PE_SECTIONS = ((".text", 0x1000, "rx", 0x4000), (".data", 0x6000, "rw", 0x1000), (".rdata", 0x7000, "r", 0x4000),
               (".bss", 0xC000, "rw", 0x180), (".idata", 0xD000, "r", 0x400))
PE_IMAGE_BASE = {8: 0x140000000, 4: 0x400000}


class _Builder:
    def __init__(self, target: Target) -> None:
        self.t = target
        self.order = ">" if target.big_endian else "<"
        self.ptrsize = target.ptrsize
        base = PE_IMAGE_BASE[target.ptrsize] if target.windows else 0
        layout = PE_SECTIONS if target.windows else ELF_SECTIONS
        self.sections = {name: _Section(name, base + offset, flags, limit) for name, offset, flags, limit in layout}
        self.symbols: List[dict] = []
        self.truth: Dict[str, int] = {}
        self.externs: Dict[str, int] = {}
        self.slots: Dict[str, int] = {}
        self.functions = 0

    # names are decorated with an underscore on 32-bit Windows
    def name(self, text: str) -> str:
        return "_" + text if self.t.windows and self.ptrsize == 4 and text.startswith("_Z") else text

    def ptr(self, value: int) -> bytes:
        return struct.pack(self.order + ("Q" if self.ptrsize == 8 else "I"), value)

    def u32s(self, words: List[int]) -> bytes:
        return struct.pack(f"{self.order}{len(words)}I", *words)

    @property
    def rodata(self) -> _Section:
        return self.sections[".rdata" if self.t.windows else ".rodata"]

    @property
    def relro(self) -> _Section:
        """Where the linker puts constant data with relocations (read-only on Windows)."""
        return self.sections[".rdata" if self.t.windows else ".data.rel.ro"]

    def extern(self, name: str) -> int:
        """An extern placeholder for an undefined symbol (ELF), as Binary Ninja maps them."""
        if name not in self.externs:
            self.externs[name] = self.sections["extern"].put(bytes(self.ptrsize), self.ptrsize)
            self.symbols.append({"address": self.externs[name], "kind": "external", "name": name})
        return self.externs[name]

    def import_slot(self, name: str, library: str = "") -> int:
        """A GOT (ELF) or IAT (PE) entry for ``name``; a GOT entry holds the extern placeholder's address."""
        if name not in self.slots:
            if self.t.windows:
                self.slots[name] = self.sections[".idata"].put(bytes(self.ptrsize), self.ptrsize)
                self.symbols.append({"address": self.slots[name], "kind": "import-slot", "library": library,
                                     "name": name})
            else:
                self.slots[name] = self.sections[".got"].put(self.ptr(self.extern(name)), self.ptrsize)
                self.symbols.append({"address": self.slots[name], "kind": "import-slot", "name": name})
        return self.slots[name]

    def function(self, name: str) -> int:
        """A zero-filled function of 0x80 bytes in ``.text``."""
        text = self.sections[".text"]
        address = text.start + 0x100 + 0x80 * self.functions
        self.functions += 1
        self.truth[self.name(name)] = address
        return address

    def getter(self, name: str, target: int, load: bool) -> int:
        """A getter that returns ``target`` (``load``: the pointer stored there): one instruction and ``ret``."""
        address = self.function(name)
        if self.ptrsize == 8:   # lea rax, [rip + target] / mov rax, [rip + target]; ret
            code = bytes([0x48, 0x8B if load else 0x8D, 0x05]) + struct.pack("<i", target - (address + 7)) + b"\xc3"
        else:                   # mov eax, target / mov eax, [target]; ret
            code = bytes([0xA1 if load else 0xB8]) + struct.pack("<I", target) + b"\xc3"
        self.sections[".text"].patch(address, code)
        return address

    def regions(self) -> List[dict]:
        text = self.sections[".text"]
        text.data += bytes(text.limit - len(text.data))
        out = []
        for section in self.sections.values():
            if section.name == ".bss":
                section.data = bytearray(section.limit)
            if section.data:
                out.append({"name": section.name, "start": section.start, "flags": section.flags,
                            "data": base64.b64encode(bytes(section.data)).decode("ascii")})
        return out


def _metatype_count(cls: FClass) -> int:
    functions = list(cls.signals) + list(cls.slots) + list(cls.methods)
    return 1 + len(cls.properties) + len(cls.enums) + sum(1 + len(f.params) for f in functions) + \
        sum(len(f.params) for f in cls.constructors)


def build(name: str) -> dict:
    """The fixture ``name`` (a key of :data:`TARGETS`) as the dictionary :class:`qtfixtures.Fixture` reads."""
    t = TARGETS[name]
    b = _Builder(t)
    revision = t.revision
    classes = fixture_classes(revision)
    qt_core = "Qt5Core.dll" if t.qt5 else "Qt6Core.dll"

    # imports: Qt's functions and meta object, and a few C runtime functions on Windows
    if t.windows:
        for library, names in WINDOWS_IMPORTS:
            for import_name in names:
                b.import_slot(import_name, library)
        for import_name in (QOBJECT_META,) + QT_FUNCTIONS:
            b.import_slot(b.name(import_name), qt_core)
    else:
        b.extern(QOBJECT_META)
        if not t.qt5:
            b.import_slot(QOBJECT_META)  # code that takes &QObject::staticMetaObject loads it from the GOT
        for import_name in QT_FUNCTIONS + ("_Z13qFlagLocationPKc",):
            b.import_slot(import_name)

    # the tables (revision 13 emits the data array and the string table as one object, data first)
    tables: Dict[str, Tuple[int, int]] = {}
    for cls in classes:
        strings, words = MocWriter(revision).build(cls)
        blob = string_table(strings, t.qt5, t.ptrsize, t.big_endian)
        if revision >= 13:
            data = b.rodata.put(b.u32s(words), 32)
            stringdata = b.rodata.put(blob)
            b.truth[b.name(static_content(cls.name, cls.name == "fx"))] = data
        else:
            data = b.rodata.put(b.u32s(words), 32)
            stringdata = b.rodata.put(blob, 32)
            string_symbol, data_symbol = table_names(cls.name, revision)
            b.truth[b.name(string_symbol)] = stringdata
            b.truth[b.name(data_symbol)] = data
        tables[cls.name] = (data, stringdata)
    for signal, slot, line in CONNECT_STRINGS:   # main.cpp's SIGNAL()/SLOT() strings (Linux debug builds keep
        for text in (signal, slot):               # the source location after the string)
            b.rodata.put(text.encode() + b"\0" + (b"" if t.windows else f"main.cpp:{line}".encode() + b"\0"))

    # code: qt_static_metacall of every class with members, and the getters of Qt 6 on Windows
    metacalls = {cls.name: b.function(static_metacall(cls.name)) for cls in classes if
                 cls.signals or cls.slots or cls.methods or cls.properties or cls.constructors}
    if t.windows and t.qt5:   # the dynamic initializer that writes the imported superclass links at start-up
        b.truth["_GLOBAL__sub_I.00101_" + static_metacall("Point")] = b.sections[".text"].start + 0x3000

    # where each record goes: Qt 5 links an imported base (Windows) and a gadget base at run time, so those
    # records stay writable; Windows keeps constant records read-only
    def section_for(cls: FClass) -> _Section:
        if t.qt5 and (cls.name == "Point3" or (t.windows and SUPERCLASS.get(cls.name) == "QObject")):
            return b.sections[".data"]
        return b.relro

    layout_slots = 6 if t.qt5 else (8 if t.windows else 7)
    by_name = {cls.name: cls for cls in classes}
    records = {name: section_for(by_name[name]).put(bytes(layout_slots * t.ptrsize), 16) for name in RECORD_ORDER}
    for cls in classes:
        b.truth[b.name(static_meta_object(cls.name))] = records[cls.name]

    getters: Dict[str, int] = {}

    def getter_of(base: str) -> int:
        if base not in getters:
            if base == "QObject":
                getters[base] = b.getter(getter_name(QOBJECT_META), b.slots[b.name(QOBJECT_META)], True)
            else:
                getters[base] = b.getter(getter_name(static_meta_object(base)), records[base], False)
        return getters[base]

    for cls in classes:
        data, stringdata = tables[cls.name]
        base = SUPERCLASS.get(cls.name)
        direct = getter = 0
        if base == "QObject":
            if not t.windows:
                direct = b.externs[QOBJECT_META]
            elif not t.qt5:
                getter = getter_of(base)
        elif base == "Point":
            if t.windows and revision >= 13:
                getter = b.getter(gadget_getter_name(base), records[base], False)
            elif not t.qt5:
                direct = records[base]
        elif base is not None:
            if t.windows and not t.qt5:
                getter = getter_of(base)
            else:
                direct = records[base]
        related = 0
        if cls.name in RELATED:
            target = RELATED[cls.name]
            entries = [(0, getter_of(target)), (0, 0)] if t.windows and not t.qt5 else [(records[target],), (0,)]
            related = b.relro.put(b"".join(b.ptr(v) for entry in entries for v in entry), t.ptrsize)
            b.truth[b.name(extradata_name(cls.name, revision))] = related
        metatypes = 0
        if not t.qt5:
            interface = b.relro.put(bytes(4 * t.ptrsize), 16)   # stands for the QMetaTypeInterface objects
            metatypes = b.relro.put(b"".join(b.ptr(interface) for _ in range(_metatype_count(cls))), t.ptrsize)
        fields = [direct] + ([getter] if t.windows and not t.qt5 else [])
        fields += [stringdata, data, metacalls.get(cls.name, 0), related] + ([] if t.qt5 else [metatypes]) + [0]
        section = section_for(cls)
        section.patch(records[cls.name], b"".join(b.ptr(v) for v in fields))

    return {
        "qt_version": t.qt_version,
        "moc_revision": revision,
        "target": t.target,
        "format": t.format,
        "ptrsize": t.ptrsize,
        "big_endian": t.big_endian,
        "regions": b.regions(),
        "symbols": sorted(b.symbols, key=lambda s: (s["address"], s["name"])),
        "truth": dict(sorted(b.truth.items())),
    }
