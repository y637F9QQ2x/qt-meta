"""The recovered classes: a parsed meta object plus what its superclass link resolves to."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from types import MappingProxyType
from typing import Dict, Iterator, List, Mapping, Optional, Tuple

from . import constants as C
from .metaobject import Layout, MetaObjectRecord, ParsedMetaObject
from .moc import MocData
from .strings import StringTable
from .symbols import c_identifier, short_name

__all__ = ["ClassRef", "EXTERNAL", "INTERNAL", "NONE", "QtClass", "QtMetadata", "RUNTIME", "UNKNOWN"]

NONE = "none"            # no superclass (QObject itself, a gadget or a namespace)
INTERNAL = "internal"    # a meta object in this binary
EXTERNAL = "external"    # a meta object in another module, named by an import or extern symbol
UNKNOWN = "unknown"      # a pointer the analysis could not attribute
RUNTIME = "runtime"      # the link is written at run time (Qt 5 with an imported base class on Windows)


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

    def stat(self, name: str) -> int:
        return dict(self.stats).get(name, 0)

    def children(self, cls: QtClass) -> Tuple[QtClass, ...]:
        """The recovered classes whose superclass is ``cls``."""
        return self._children.get(cls.address, ())
