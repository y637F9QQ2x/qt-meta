"""Name and type the functions moc generated code dispatches to.

Two kinds of evidence, which the adapter collects from Binary Ninja's IL:

* **Signals.**  The body moc writes for every signal calls
  ``QMetaObject::activate(this, &Class::staticMetaObject, <local index>, args)``.
  A small function whose activate calls all name one (meta object, index)
  pair is that signal; any other activate call is an ``emit`` (an inlined
  signal) and only gets a comment.
* **qt_static_metacall.**  Its ``InvokeMetaMethod`` switch calls method *i*
  in case *i*; the ``ReadProperty``/``WriteProperty``/``ResetProperty``
  switches call property *i*'s accessors; ``CreateInstance`` (after
  ``operator new``) and ``ConstructInPlace`` (Qt 6.5 and later, placement
  new) call constructor *i*.  The first call to a function of the binary in
  a case is taken as the dispatched function (the adapter leaves out calls
  to imports and calls whose arguments are all constants, such as
  ``operator new(size)``: a method call always passes ``this``).

:func:`method_prototype` writes C prototypes for the dispatched functions,
but only when the parameter passing is unambiguous: Qt normalizes
``const T &`` to ``T``, so a class type that may be passed by value or by
reference, or returned in registers, is left untyped, and so is a method
whose hidden result pointer the target passes in a way a C prototype cannot
express.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import constants as C
from .model import MAX_TEXT_CHARS, QtClass, clip_name, clipped_method
from .moc import Method, Property
from .symbols import c_identifier

__all__ = ["Abi", "ActivateCall", "Binding", "DispatchCase", "EmitNote", "bind_dispatch", "bind_signals",
           "enum_type_map", "merge_bindings", "method_prototype", "static_metacall_prototype"]

#: A signal body is small: at most this many basic blocks.
SIGNAL_MAX_BLOCKS = 6

HIGH = "high"
MEDIUM = "medium"


@dataclass(frozen=True)
class ActivateCall:
    """A call ``QMetaObject::activate(obj, meta_object, index, args)`` at ``site`` in ``function``."""

    function: int
    site: int
    meta_object: int
    index: int
    blocks: int = 1


@dataclass(frozen=True)
class DispatchCase:
    """Case ``index`` of a switch in ``qt_static_metacall`` under ``_c == call`` (``None``: not known)."""

    call: Optional[int]
    index: int
    callees: Tuple[int, ...]


@dataclass(frozen=True)
class Binding:
    """The function at ``address`` is ``role`` of ``class_name`` (a method, a property accessor, ...)."""

    address: int
    class_name: str
    role: str
    member: str
    confidence: str
    evidence: str
    method: Optional[Method] = None
    prop: Optional[Property] = None
    #: The meta object of the class (tells apart two classes of one name; not compared).
    class_address: Optional[int] = field(default=None, compare=False)

    @property
    def name(self) -> str:
        return f"{self.class_name}::{self.member}"

    def describe(self) -> str:
        """A function comment (names clipped, at most about :data:`model.MAX_TEXT_CHARS` characters)."""
        class_name = clip_name(self.class_name)
        if self.method is not None:
            what = f"{self.role} {clipped_method(self.method).declaration(class_name)}"
        elif self.prop is not None:
            what = f"{self.role} of property {clip_name(self.prop.type.name)} {clip_name(self.prop.name)}"
        else:
            what = self.role
        return clip_name(f"{class_name}: {what} ({self.evidence})", MAX_TEXT_CHARS)


@dataclass(frozen=True)
class EmitNote:
    """An activate call that is not a signal body: an emit of ``class_name::signature``."""

    function: int
    site: int
    class_name: str
    signature: str

    @property
    def text(self) -> str:
        """The comment for the call site (names clipped, at most :data:`model.MAX_TEXT_CHARS` characters)."""
        return clip_name(f"emit {clip_name(self.class_name)}::{clip_name(self.signature, MAX_TEXT_CHARS)}",
                         MAX_TEXT_CHARS)


def bind_signals(calls: Iterable[ActivateCall], classes: Mapping[int, QtClass]
                 ) -> Tuple[List[Binding], List[EmitNote]]:
    """Signal bodies from ``QMetaObject::activate`` calls (``classes`` by meta-object address)."""
    by_function: Dict[int, List[ActivateCall]] = {}
    notes: List[EmitNote] = []
    for call in calls:
        cls = classes.get(call.meta_object)
        if cls is None or not 0 <= call.index < cls.moc.signal_count:
            continue
        by_function.setdefault(call.function, []).append(call)
    bindings: List[Binding] = []
    for function, found in sorted(by_function.items()):
        targets = {(call.meta_object, call.index) for call in found}
        first = found[0]
        cls = classes[first.meta_object]
        if len(targets) == 1 and max(call.blocks for call in found) <= SIGNAL_MAX_BLOCKS and \
                function != cls.static_metacall:
            method = cls.moc.methods[first.index]
            bindings.append(Binding(function, cls.name, "signal", method.name, HIGH,
                                    f"calls QMetaObject::activate with signal index {first.index}", method,
                                    class_address=cls.address))
            continue
        for call in found:
            owner = classes[call.meta_object]
            notes.append(EmitNote(function, call.site, owner.name, owner.moc.methods[call.index].signature))
    return bindings, notes


def bind_dispatch(cls: QtClass, cases: Iterable[DispatchCase]) -> List[Binding]:
    """Methods, constructors and property accessors from the switches of ``cls``'s ``qt_static_metacall``."""
    revision = min(cls.revision, C.MAX_KNOWN_REVISION)
    invoke = C.call_value("InvokeMetaMethod", revision)
    read = C.call_value("ReadProperty", revision)
    write = C.call_value("WriteProperty", revision)
    reset = C.call_value("ResetProperty", revision)
    creators = {value for value in (C.call_value("CreateInstance", revision),
                                    C.call_value("ConstructInPlace", revision)) if value >= 0}
    moc = cls.moc
    out: List[Binding] = []
    for case in cases:
        if not case.callees:
            continue
        target = case.callees[0]
        if target == cls.static_metacall:
            continue
        call = case.call
        label = C.call_name(call, revision) if call is not None else "switch"
        if call is None and not moc.properties and not moc.constructors:
            call = invoke
            label = "InvokeMetaMethod (assumed)"
        evidence = f"qt_static_metacall {label} case {case.index}"
        if call == invoke and 0 <= case.index < len(moc.methods):
            method = moc.methods[case.index]
            out.append(Binding(target, cls.name, method.kind, method.name, MEDIUM, evidence, method,
                               class_address=cls.address))
        elif call in creators and 0 <= case.index < len(moc.constructors):
            method = moc.constructors[case.index]
            out.append(Binding(target, cls.name, "constructor", cls.short_name, MEDIUM, evidence, method,
                               class_address=cls.address))
        elif call in (read, write, reset) and 0 <= case.index < len(moc.properties):
            prop = moc.properties[case.index]
            if call == read:
                role, member = "READ accessor", prop.name
            elif call == write:
                role = "WRITE accessor"
                member = ("set" + prop.name[:1].upper() + prop.name[1:]) if prop.has(C.PROP_STD_CPP_SET) else \
                    f"{prop.name}_write"
            else:
                role, member = "RESET function", f"{prop.name}_reset"
            out.append(Binding(target, cls.name, role, member, MEDIUM, evidence, None, prop,
                               class_address=cls.address))
    return out


def _rank(binding: Binding) -> Tuple[int, int, int]:
    method = binding.method
    return (1 if binding.confidence == HIGH else 0, 0 if method is None or method.cloned else 1,
            len(method.arguments) if method is not None else 0)


def merge_bindings(bindings: Iterable[Binding]) -> Tuple[Dict[int, Binding], List[str]]:
    """One binding per function: high confidence first, then the full (not cloned) signature.

    A function claimed for two different members keeps the best claim and is
    reported in the returned conflicts.
    """
    chosen: Dict[int, Binding] = {}
    conflicts: List[str] = []
    for binding in bindings:
        current = chosen.get(binding.address)
        if current is None:
            chosen[binding.address] = binding
            continue
        better = binding if _rank(binding) > _rank(current) else current
        if current.name != binding.name:
            conflicts.append(f"{binding.address:#x} is claimed as {current.name} and as {binding.name}; "
                             f"kept {better.name}")
        chosen[binding.address] = better
    return chosen, conflicts


# --------------------------------------------------------------------------- prototypes


@dataclass(frozen=True)
class Abi:
    """How member functions receive ``this`` and return class objects on the target.

    ``msvc`` is the Microsoft C++ ABI (MSVC, clang-cl); MinGW builds use the
    Itanium C++ ABI like every other platform.  ``thiscall`` is 32-bit x86
    Windows (``this`` in ECX, for MSVC and MinGW alike).
    ``indirect_result_register`` is a target that passes the hidden result
    pointer in a register of its own rather than as an argument (x8 on
    AArch64), which a C prototype cannot express.
    """

    ptrsize: int = 8
    msvc: bool = False
    thiscall: bool = False
    long_size: int = 8
    indirect_result_register: bool = False


_PRIMITIVES = {
    "void": "void", "bool": "bool", "int": "int32_t", "uint": "uint32_t", "short": "int16_t", "ushort": "uint16_t",
    "char": "char", "signed char": "int8_t", "uchar": "uint8_t", "qlonglong": "int64_t", "qulonglong": "uint64_t",
    "double": "double", "float": "float", "qreal": "double", "char16_t": "uint16_t", "char32_t": "uint32_t",
    "qint8": "int8_t", "quint8": "uint8_t", "qint16": "int16_t", "quint16": "uint16_t", "qint32": "int32_t",
    "quint32": "uint32_t", "qint64": "int64_t", "quint64": "uint64_t", "unsigned int": "uint32_t",
    "unsigned short": "uint16_t", "unsigned char": "uint8_t", "long long": "int64_t",
    "unsigned long long": "uint64_t", "qsizetype": "intptr_t", "quintptr": "uintptr_t", "qintptr": "intptr_t",
    "qptrdiff": "intptr_t", "size_t": "size_t",
}
#: Qt classes that are never trivially copyable (user-defined copy constructor or destructor):
#: passed and returned through a pointer by the Itanium ABI and on 64-bit Windows.  Trivially
#: copyable classes (QModelIndex, QTextLength, QColor, QSize, ...) are left out: by value they
#: travel in registers or on the stack, by reference through a pointer, and moc's normalized
#: signature does not say which.
_NONTRIVIAL = {
    "QString", "QByteArray", "QVariant", "QStringList", "QVariantList", "QVariantMap", "QVariantHash", "QUrl",
    "QDateTime", "QLocale", "QBitArray", "QRegularExpression", "QJsonValue", "QJsonObject", "QJsonArray",
    "QJsonDocument", "QCborValue", "QCborArray", "QCborMap", "QByteArrayList", "QPixmap", "QImage", "QIcon",
    "QFont", "QBrush", "QPen", "QPalette", "QRegion", "QPolygon", "QPolygonF", "QTextFormat", "QKeySequence",
    "QCursor", "QBitmap", "QEasingCurve", "QPersistentModelIndex", "QVariantPair",
}
_NONTRIVIAL_TEMPLATES = ("QList<", "QVector<", "QMap<", "QHash<", "QSet<", "QMultiMap<", "QMultiHash<",
                         "QSharedPointer<", "QPointer<", "QWeakPointer<", "QQueue<", "QStack<", "std::vector<",
                         "std::map<", "std::function<", "std::string")


def _enum_like(cls: QtClass, name: str) -> Optional[str]:
    short = name.rsplit("::", 1)[-1]
    for enum in cls.moc.enumerators:
        if short in (enum.name, enum.enum_name):
            return "int64_t" if enum.is_64bit else "int32_t"
    return None


def _c_type(name: str, cls: QtClass, abi: Abi, enum_types: Mapping[str, str]) -> Tuple[Optional[str], bool]:
    """``(C type, passed through a pointer)`` for the Qt type ``name``; ``(None, False)`` when ambiguous."""
    text = " ".join(name.replace("const ", " ").split())
    if text in ("long", "ulong", "unsigned long"):
        return ("int" if text == "long" else "uint") + f"{8 * abi.long_size}_t", False
    if text in _PRIMITIVES:
        return _PRIMITIVES[text], False
    if text.endswith("*"):
        pointee = text.rstrip("*").strip()
        stars = "*" * (len(text) - len(text.rstrip("*")))
        if pointee in _PRIMITIVES:
            return _PRIMITIVES[pointee] + stars, False
        if pointee.replace("::", "").replace("_", "a").isalnum() and pointee[:1].isalpha():
            return f"struct {c_identifier(pointee)}{stars}", False
        return "void*", False
    enum = _enum_like(cls, text) or enum_types.get(text)
    if enum is not None:
        return enum, False
    if text in _NONTRIVIAL or text.startswith(_NONTRIVIAL_TEMPLATES):
        return "void*", True
    return None, False


def _param_name(name: str, index: int) -> str:
    clean = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name)
    if not clean or clean[0].isdigit() or clean in ("this", "result"):
        return f"arg{index + 1}"
    return clean


def method_prototype(cls: QtClass, method: Method, abi: Abi,
                     enum_types: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """A C declaration ``ret f(struct Class* this, ...)`` for ``method``, or ``None`` when ambiguous.

    ``enum_types`` names further enum/flag types (``fx::Channel``) known from
    other classes, as ``{type name: C type}``.
    """
    enums = enum_types or {}
    this = f"struct {cls.identifier}* this"
    params: List[str] = []
    for index, arg in enumerate(method.arguments):
        ctype, indirect = _c_type(arg.type.name, cls, abi, enums)
        if ctype is None:
            return None
        if indirect and abi.msvc and abi.ptrsize == 4:
            # 32-bit MSVC builds a class passed by value in the argument area itself; moc's
            # normalized "T" does not tell that apart from "const T &" (a pointer)
            return None
        params.append(f"{ctype} {_param_name(arg.name, index)}")
    convention = "__thiscall " if abi.thiscall else ""
    if method.kind == "constructor":
        ret = f"struct {cls.identifier}*" if abi.msvc else "void"
        return f"{ret} {convention}f({', '.join([this] + params)})"
    ret, indirect = _c_type(method.return_name or "void", cls, abi, enums)
    if ret is None:
        return None
    if indirect:
        if abi.indirect_result_register or (abi.thiscall and not abi.msvc):
            # x8 on AArch64; MinGW's thiscall with a hidden result pointer is not modelled
            return None
        hidden = "void* result"
        ordered = [this, hidden] + params if abi.msvc else [hidden, this] + params
        return f"void* {convention}f({', '.join(ordered)})"
    return f"{ret} {convention}f({', '.join([this] + params)})"


def static_metacall_prototype() -> str:
    """``void qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)`` as C (a static function)."""
    return "void f(struct QObject* _o, enum QMetaObjectCall _c, int32_t _id, void** _a)"


def enum_type_map(classes: Sequence[QtClass]) -> Dict[str, str]:
    """``{"Counter::Mode": "int32_t", ...}`` for every enum and flag type of the recovered classes."""
    out: Dict[str, str] = {}
    for cls in classes:
        for enum in cls.moc.enumerators:
            ctype = "int64_t" if enum.is_64bit else "int32_t"
            for name in {enum.name, enum.enum_name}:
                out[f"{cls.name}::{name}"] = ctype
    return out
