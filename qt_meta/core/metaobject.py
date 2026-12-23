"""The ``QMetaObject`` record, and the parse of one meta object (record, strings, data).

``QMetaObject::d`` is a struct of pointer-sized fields:

=================  ===================================================================
layout             fields
=================  ===================================================================
Qt 5               superdata, stringdata, data, static_metacall, relatedMetaObjects,
                   extradata
Qt 6               superdata, stringdata, data, static_metacall, relatedMetaObjects,
                   metaTypes, extradata
Qt 6 (Windows)     superdata.direct, superdata.indirect, stringdata, data,
                   static_metacall, relatedMetaObjects, metaTypes, extradata
=================  ===================================================================

On Windows Qt 6 compiles ``QMetaObject::SuperData`` as two pointers (a direct
pointer, null when a getter function is used, and the getter); related
meta objects are an array of ``SuperData`` entries of the same shape ending
with a null entry.  ``extradata`` is always null in moc output.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple, TypeVar

from . import constants as C
from .budget import WorkBudget
from .errors import ParseError
from .memory import MemoryImage
from .moc import MocData, parse_moc_data, read_header
from .strings import QT5, QT6, StringTable, read_strings

_T = TypeVar("_T")
#: Decoded tables (or the error they raised) by what decides them; see :func:`parse_meta_object`.
ParseCache = Dict[tuple, object]

__all__ = ["Layout", "MAX_RELATED", "MAX_TOTAL_RELATED", "MetaObjectRecord", "ParsedMetaObject",
           "layouts_for_revision", "parse_meta_object", "read_record", "read_related",
           "read_related_partial"]

#: Hard cap on the related meta objects read from one class.
MAX_RELATED = 256
#: Related-meta-object links one analysis follows and keeps, over all classes (real binaries have at
#: most a few thousand; many crafted records can share one array of :data:`MAX_RELATED` entries).
MAX_TOTAL_RELATED = 1 << 16
_CLASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*")


class Layout(enum.Enum):
    QT5 = "qt5"
    QT6 = "qt6"
    QT6_INDIRECT = "qt6-indirect"

    @property
    def slots(self) -> int:
        return {"qt5": 6, "qt6": 7, "qt6-indirect": 8}[self.value]

    @property
    def data_slot(self) -> int:
        """The index of the ``data`` field (the field the scanner finds first)."""
        return 3 if self is Layout.QT6_INDIRECT else 2

    @property
    def string_kind(self) -> str:
        return QT5 if self is Layout.QT5 else QT6

    @property
    def fields(self) -> Tuple[str, ...]:
        if self is Layout.QT5:
            return ("superdata", "stringdata", "data", "static_metacall", "relatedMetaObjects", "extradata")
        names = ("stringdata", "data", "static_metacall", "relatedMetaObjects", "metaTypes", "extradata")
        if self is Layout.QT6:
            return ("superdata",) + names
        return ("superdata_direct", "superdata_getter") + names

    @property
    def label(self) -> str:
        return {"qt5": "Qt 5", "qt6": "Qt 6", "qt6-indirect": "Qt 6 (superclass getters, Windows)"}[self.value]


def layouts_for_revision(revision: int) -> Tuple[Layout, ...]:
    """The record layouts a data array of ``revision`` can belong to."""
    return (Layout.QT5,) if revision <= 8 else (Layout.QT6, Layout.QT6_INDIRECT)


@dataclass(frozen=True)
class MetaObjectRecord:
    """The pointer fields of a ``QMetaObject`` at ``address``."""

    address: int
    layout: Layout
    ptrsize: int
    slots: Tuple[int, ...]

    def field(self, name: str) -> int:
        return self.slots[self.layout.fields.index(name)]

    def field_address(self, name: str) -> int:
        return self.address + self.layout.fields.index(name) * self.ptrsize

    @property
    def size(self) -> int:
        return self.layout.slots * self.ptrsize

    @property
    def superdata(self) -> int:
        """The direct superclass pointer (null when a getter is used)."""
        return self.slots[0]

    @property
    def super_getter(self) -> int:
        return self.slots[1] if self.layout is Layout.QT6_INDIRECT else 0

    @property
    def stringdata(self) -> int:
        return self.field("stringdata")

    @property
    def data(self) -> int:
        return self.field("data")

    @property
    def static_metacall(self) -> int:
        return self.field("static_metacall")

    @property
    def related(self) -> int:
        return self.field("relatedMetaObjects")

    @property
    def metatypes(self) -> int:
        return 0 if self.layout is Layout.QT5 else self.field("metaTypes")

    @property
    def extradata(self) -> int:
        return self.field("extradata")


def read_record(image: MemoryImage, address: int, layout: Layout) -> MetaObjectRecord:
    if address % image.ptrsize:
        raise ParseError("meta object is not pointer-aligned", address)
    return MetaObjectRecord(address, layout, image.ptrsize, image.ptrs(address, layout.slots))


def read_related_partial(image: MemoryImage,
                         record: MetaObjectRecord) -> Tuple[Tuple[Tuple[int, int], ...], Optional[str]]:
    """The ``(direct, getter)`` pairs read before the null entry, and why the read stopped short.

    The reason is ``None`` when the array ends with its null entry.  An
    array with no null entry within :data:`MAX_RELATED` entries, or one that
    runs off its region, keeps the pairs read before that point.
    """
    if not record.related:
        return (), None
    pair = record.layout is Layout.QT6_INDIRECT
    step = image.ptrsize * (2 if pair else 1)
    out: List[Tuple[int, int]] = []
    for index in range(MAX_RELATED):
        try:
            values = image.ptrs(record.related + index * step, 2 if pair else 1)
        except ParseError:
            return tuple(out), f"related meta object {index} is not mapped"
        direct, getter = (values[0], values[1]) if pair else (values[0], 0)
        if not direct and not getter:
            return tuple(out), None
        out.append((direct, getter))
    return tuple(out), f"more than {MAX_RELATED} related meta objects"


def read_related(image: MemoryImage, record: MetaObjectRecord) -> Tuple[Tuple[int, int], ...]:
    """The ``(direct, getter)`` pairs of the related meta objects (getter 0 outside the Windows layout).

    Raises :class:`ParseError` when the array is cut short (see :func:`read_related_partial`).
    """
    pairs, problem = read_related_partial(image, record)
    if problem is not None:
        raise ParseError(problem, record.related)
    return pairs


@dataclass(frozen=True)
class ParsedMetaObject:
    record: MetaObjectRecord
    strings: StringTable
    moc: MocData

    @property
    def class_name(self) -> str:
        return self.moc.class_name


def _code_pointer(image: MemoryImage, value: int, what: str, address: int) -> None:
    if value and not image.is_executable(value):
        raise ParseError(f"{what} {value:#x} does not point to code", address)


@dataclass(frozen=True)
class _Failure:
    """A remembered ParseError (raised anew each time, so no traceback piles up on one exception)."""

    kind: type
    message: str
    offset: Optional[int]
    reason: str


def _cached(cache: Optional[ParseCache], key: tuple, compute: Callable[[], _T]) -> _T:
    """``compute()``, remembered in ``cache`` under ``key`` (a ParseError is remembered and raised anew)."""
    if cache is None:
        return compute()
    if key not in cache:
        try:
            cache[key] = compute()
        except ParseError as exc:
            cache[key] = _Failure(type(exc), exc.message, exc.offset, exc.reason)
    value = cache[key]
    if isinstance(value, _Failure):
        raise value.kind(value.message, value.offset, reason=value.reason)
    return value  # type: ignore[return-value]


def parse_meta_object(image: MemoryImage, address: int, layout: Layout, *, strict: bool = True,
                      allow_newer: bool = False, cache: Optional[ParseCache] = None,
                      budget: Optional[WorkBudget] = None) -> ParsedMetaObject:
    """Read and validate the meta object at ``address`` in ``layout``.

    ``strict`` (used when searching) also requires what every moc version
    produces: a null ``extradata``, ``static_metacall`` and getters pointing
    to code, mapped related and metatype arrays, a C++ class name and a data
    array that passes the strict checks of :func:`parse_moc_data`.

    ``cache`` (a dict the caller keeps for one image) remembers the decoded
    string tables and data arrays, so records that share them (the layouts
    tried at one slot, or many records pointing at one array) decode them
    once.  ``budget`` (one per analysis) is charged the work of every table
    actually decoded (see :class:`budget.WorkBudget`).
    """
    record = read_record(image, address, layout)
    if not image.is_mapped(record.data, 4 * C.HEADER_SIZE):
        raise ParseError("data pointer does not point to mapped memory", address)
    revision = read_header(image, record.data)[0]
    if revision < C.MIN_REVISION:
        raise ParseError(f"data array has revision {revision}", address)
    if layout not in layouts_for_revision(revision):
        raise ParseError(f"revision {revision} data in a {layout.label} meta object", address)
    if not image.is_mapped(record.stringdata, 8):
        raise ParseError("stringdata pointer does not point to mapped memory", address)
    if strict:
        if record.extradata:
            raise ParseError("extradata is not null", address)
        _code_pointer(image, record.static_metacall, "static_metacall", address)
        if record.related and not image.is_mapped(record.related, image.ptrsize):
            raise ParseError("relatedMetaObjects is not mapped", address)
        if record.metatypes and not image.is_mapped(record.metatypes, image.ptrsize):
            raise ParseError("metaTypes is not mapped", address)
        if layout is Layout.QT6_INDIRECT:
            if record.superdata and record.super_getter:
                raise ParseError("both a direct superclass pointer and a getter", address)
            _code_pointer(image, record.super_getter, "superclass getter", address)
    kind = layout.string_kind
    strings = _cached(cache, ("strings", record.stringdata, kind),
                      lambda: read_strings(image, record.stringdata, kind, budget=budget))
    moc = _cached(cache, ("moc", record.data, record.stringdata, kind, strict, allow_newer),
                  lambda: parse_moc_data(image, record.data, strings, strict=strict, allow_newer=allow_newer,
                                         budget=budget))
    if strict and not _CLASS_NAME.fullmatch(moc.class_name):
        raise ParseError(f"class name {moc.class_name!r} is not a C++ name", address,
                         reason="class name is not a C++ name")
    return ParsedMetaObject(record, strings, moc)
