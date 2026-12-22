"""The recovered classes: a parsed meta object plus what its superclass link resolves to."""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import cached_property
from types import MappingProxyType
from typing import Dict, Iterator, List, Mapping, Optional, Tuple

from . import constants as C
from .metaobject import Layout, MetaObjectRecord, ParsedMetaObject
from .moc import Argument, Method, MocData
from .strings import StringTable
from .symbols import c_identifier, short_name

__all__ = ["ClassRef", "EXTERNAL", "INTERNAL", "MAX_NAME_CHARS", "MAX_TEXT_CHARS", "NONE", "QtClass", "QtMetadata",
           "RUNTIME", "UNKNOWN", "clip_name", "clipped_method"]

NONE = "none"            # no superclass (QObject itself, a gadget or a namespace)
INTERNAL = "internal"    # a meta object in this binary
EXTERNAL = "external"    # a meta object in another module, named by an import or extern symbol
UNKNOWN = "unknown"      # a pointer the analysis could not attribute
RUNTIME = "runtime"      # the link is written at run time (Qt 5 with an imported base class on Windows)

#: The longest name (of a class, member, type, enum or key) that reports, comments, symbols and the
#: export print in full.  Real C++ names are far shorter; a string table may hold names of up to
#: 1 MiB, which a report would otherwise repeat on every line that mentions them.
MAX_NAME_CHARS = 1024
#: The longest composed text (a signature in a label, a function comment) printed in full.
MAX_TEXT_CHARS = 4096


def clip_name(text: str, limit: int = MAX_NAME_CHARS) -> str:
    """``text``, or its first ``limit`` characters and ``...`` when it is longer."""
    return text if len(text) <= limit else text[:limit] + "..."


def _fits(method: Method) -> bool:
    if len(method.name) > MAX_NAME_CHARS or len(method.tag) > MAX_NAME_CHARS or \
            len(method.return_name) > MAX_NAME_CHARS:
        return False
    return all(len(arg.type.name) <= MAX_NAME_CHARS and len(arg.name) <= MAX_NAME_CHARS for arg in method.arguments)


def clipped_method(method: Method) -> Method:
    """``method`` with its name, tag and type and parameter names clipped by :func:`clip_name`.

    A method whose names all fit is returned as it is, so its signature and
    declaration are the ones moc wrote.
    """
    if _fits(method):
        return method
    ret = method.return_type
    return replace(method, name=clip_name(method.name), tag=clip_name(method.tag),
                   return_type=None if ret is None else replace(ret, name=clip_name(ret.name)),
                   arguments=tuple(Argument(replace(arg.type, name=clip_name(arg.type.name)), clip_name(arg.name))
                                   for arg in method.arguments))


@dataclass(frozen=True)
class ClassRef:
    """What a superclass or related-meta-object link points to."""

    kind: str
    name: str = ""
    address: Optional[int] = None
    via: str = ""

    @property
    def known(self) -> bool:
        return bool(self.name)

    def describe(self) -> str:
        if self.kind == NONE:
            return "none"
        if self.kind == RUNTIME:
            return f"{self.name} (link written at run time)" if self.name else "set at run time (not in the file)"
        if self.kind == UNKNOWN:
            where = f" {self.address:#x}" if self.address is not None else ""
            return f"unresolved pointer{where}" + (f" ({self.via})" if self.via else "")
        details = (["external"] if self.kind == EXTERNAL else []) + ([self.via] if self.via else [])
        return f"{self.name} ({', '.join(details)})" if details else self.name


@dataclass(frozen=True)
class QtClass:
    """One meta object: the parsed record, string table and data array, and its links."""

    parsed: ParsedMetaObject
    superclass: ClassRef
    related: Tuple[ClassRef, ...] = ()
    found_by: str = "scan"

    @property
    def address(self) -> int:
        return self.parsed.record.address

    @property
    def name(self) -> str:
        return self.parsed.moc.class_name

    @property
    def short_name(self) -> str:
        return short_name(self.name)

    @property
    def identifier(self) -> str:
        """The class name as moc writes it into identifiers (``fx__Worker``)."""
        return c_identifier(self.name)

    @property
    def record(self) -> MetaObjectRecord:
        return self.parsed.record

    @property
    def strings(self) -> StringTable:
        return self.parsed.strings

    @property
    def moc(self) -> MocData:
        return self.parsed.moc

    @property
    def layout(self) -> Layout:
        return self.parsed.record.layout

    @property
    def revision(self) -> int:
        return self.parsed.moc.revision

    @property
    def qt_label(self) -> str:
        return C.revision_label(self.revision)

    @property
    def qt_major(self) -> int:
        return C.qt_major(min(self.revision, C.MAX_KNOWN_REVISION))

    @property
    def static_metacall(self) -> int:
        return self.parsed.record.static_metacall

    @property
    def kind(self) -> str:
        """``object`` (Q_OBJECT), ``gadget`` (Q_GADGET) or ``namespace`` (Q_NAMESPACE or an enum-only gadget)."""
        moc = self.parsed.moc
        if not moc.flags & C.PROPERTY_ACCESS_IN_STATIC_METACALL:
            return "object"
        if self.static_metacall or moc.methods or moc.properties or moc.constructors:
            return "gadget"
        return "namespace"

    @property
    def superclass_name(self) -> str:
        return self.superclass.name


@dataclass(frozen=True)
class QtMetadata:
    """Everything the analysis found in one binary.

    The lookups (:attr:`by_address`, :attr:`by_name`, :meth:`children`) are
    built once per instance and are read-only.
    """

    classes: Tuple[QtClass, ...]
    ptrsize: int
    big_endian: bool
    warnings: Tuple[str, ...] = ()
    stats: Tuple[Tuple[str, int], ...] = ()
    #: The most common reasons the search rejected a candidate record, ``(reason, count)``, most common first.
    rejections: Tuple[Tuple[str, int], ...] = ()

    def __iter__(self) -> Iterator[QtClass]:
        return iter(self.classes)

    def __len__(self) -> int:
        return len(self.classes)

    @cached_property
    def by_address(self) -> Mapping[int, QtClass]:
        return MappingProxyType({cls.address: cls for cls in self.classes})

    @cached_property
    def by_name(self) -> Mapping[str, QtClass]:
        out: Dict[str, QtClass] = {}
        for cls in self.classes:
            out.setdefault(cls.name, cls)
        return MappingProxyType(out)

    @cached_property
    def _children(self) -> Mapping[int, Tuple[QtClass, ...]]:
        out: Dict[int, List[QtClass]] = {}
        for cls in self.classes:
            if cls.superclass.kind == INTERNAL and cls.superclass.address is not None:
                out.setdefault(cls.superclass.address, []).append(cls)
        return MappingProxyType({address: tuple(found) for address, found in out.items()})

    def find(self, name: str) -> Optional[QtClass]:
        return self.by_name.get(name)

    @property
    def revisions(self) -> Tuple[int, ...]:
        return tuple(sorted({cls.revision for cls in self.classes}))

    @property
    def layouts(self) -> Tuple[Layout, ...]:
        return tuple(sorted({cls.layout for cls in self.classes}, key=lambda layout: layout.value))

    @property
    def externals(self) -> Tuple[str, ...]:
        """The external classes the recovered classes derive from or refer to."""
        names = {ref.name for cls in self.classes for ref in (cls.superclass,) + cls.related
                 if ref.kind == EXTERNAL and ref.name}
        return tuple(sorted(names))

    @property
    def external_bases(self) -> Tuple[str, ...]:
        """The external classes the recovered classes derive from (related meta objects are not bases)."""
        names = {cls.superclass.name for cls in self.classes
                 if cls.superclass.kind == EXTERNAL and cls.superclass.name}
        return tuple(sorted(names))

    def stat(self, name: str) -> int:
        return dict(self.stats).get(name, 0)

    def children(self, cls: QtClass) -> Tuple[QtClass, ...]:
        """The recovered classes whose superclass is ``cls``."""
        return self._children.get(cls.address, ())
