"""Attribute superclass and related-meta-object links to classes.

A link is a pointer (or, in the Qt 6 Windows layout, a getter function) to
the base class's ``staticMetaObject``.  The pointer may lead

* to a meta object recovered in this binary (an *internal* base);
* to an address a symbol names ``Base::staticMetaObject``: an extern
  placeholder (ELF and Mach-O imports), an import slot (a GOT or IAT entry),
  or the executable's copy of an imported variable;
* nowhere useful (an *unknown* link, kept with its address).

A null superclass pointer in writable data is how Qt 5 links an imported
base class on Windows: the pointer is filled in by a dynamic initializer at
start-up.  With ``runtime_links`` (Windows binaries) such links are *runtime*
links, which the adapter resolves from the initializer's code where it can;
elsewhere a null pointer means no superclass.
"""

from __future__ import annotations

from typing import Dict, List, Mapping, Optional, Tuple

from . import constants as C
from .getters import DIRECT, NULL, decode_getter
from .memory import MemoryImage
from .metaobject import MAX_TOTAL_RELATED, Layout, ParsedMetaObject, read_related_partial
from .model import EXTERNAL, INTERNAL, NONE, RUNTIME, UNKNOWN, ClassRef
from .symbols import EXTERNAL as SYM_EXTERNAL
from .symbols import IMPORT_FUNCTION, IMPORT_SLOT, SymbolTable

__all__ = ["MAX_CUT_NOTES", "Resolver"]

#: Related arrays cut short that one resolver names in a note of its own; later ones are counted.
MAX_CUT_NOTES = 32


class Resolver:
    """Resolves links against the recovered meta objects (by address) and the symbols.

    The related meta objects of one resolver (one analysis) are capped at
    :data:`metaobject.MAX_TOTAL_RELATED` links in all; :attr:`notes` says when
    the cap cut some off, and names the related arrays cut short (no null
    entry within :data:`metaobject.MAX_RELATED` entries, or the end of the
    mapped memory), whose links read before the cut are kept.
    """

    def __init__(self, image: MemoryImage, symbols: SymbolTable, objects: Mapping[int, ParsedMetaObject],
                 arch: Optional[str] = None, runtime_links: bool = False) -> None:
        self.image = image
        self.runtime_links = runtime_links
        self.symbols = symbols
        self.objects = objects
        self.arch = arch
        self.by_name: Dict[str, ParsedMetaObject] = {}
        for parsed in objects.values():
            self.by_name.setdefault(parsed.class_name, parsed)
        self.related_limit = MAX_TOTAL_RELATED
        self.related_left = self.related_limit
        self._notes: List[str] = []
        self._cap_noted = False
        self._cut_arrays = 0
        # the links of each related array (by address and layout), resolved once: records may share one
        self._related: Dict[Tuple[int, Layout], Tuple[ClassRef, ...]] = {}

    @property
    def notes(self) -> List[str]:
        """The notes of this resolver: the cap, and the related arrays cut short (at least how many)."""
        notes = list(self._notes)
        if self._cut_arrays > MAX_CUT_NOTES:
            notes.append(f"{self._cut_arrays - MAX_CUT_NOTES} more related meta-object arrays were cut short; "
                         "the links read before each cut were kept")
        return notes

    def _named(self, address: int, via: str) -> Optional[ClassRef]:
        found = self.symbols.meta_class_at(address)
        if found is None:
            return None
        meta, symbol = found
        imported = symbol.kind in (SYM_EXTERNAL, IMPORT_SLOT, IMPORT_FUNCTION)
        if symbol.kind == IMPORT_SLOT:
            via = f"{via}, import slot" if via and via != "pointer" else "import slot"
        internal = self.by_name.get(meta.class_name)
        if not imported and internal is not None:
            return ClassRef(INTERNAL, meta.class_name, internal.record.address, via or "symbol")
        return ClassRef(EXTERNAL if imported else INTERNAL, meta.class_name, address, via or "symbol")

    def pointer(self, value: int, via: str = "pointer") -> ClassRef:
        """What the meta-object pointer ``value`` refers to.

        An unnamed pointer slot is not followed: the first field of a meta
        object the search did not decode would look like one and name the
        wrong base class.
        """
        if not value:
            return ClassRef(NONE)
        parsed = self.objects.get(value)
        if parsed is not None:
            return ClassRef(INTERNAL, parsed.class_name, value, via)
        named = self._named(value, via)
        if named is not None:
            return named
        return ClassRef(UNKNOWN, "", value, via)

    def getter(self, address: int) -> ClassRef:
        """What the superclass getter function at ``address`` returns."""
        named = self.symbols.meta_class_at(address)
        if named is not None and named[0].getter:
            name = named[0].class_name
            internal = self.by_name.get(name)
            if internal is not None:
                return ClassRef(INTERNAL, name, internal.record.address, "getter")
        target = decode_getter(self.image, address, self.arch)
        if target is None:
            if named is not None and named[0].getter:
                return ClassRef(EXTERNAL, named[0].class_name, address, "getter symbol")
            return ClassRef(UNKNOWN, "", address, "getter not decoded")
        if target.kind == NULL:
            return ClassRef(NONE, "", None, "getter returns null")
        if target.kind == DIRECT:
            found = self.pointer(target.address, "getter")
        else:
            found = self._named(target.address, "getter")
            if found is None:
                found = self.pointer(target.address, "getter")
        if found.kind == UNKNOWN and named is not None and named[0].getter:
            return ClassRef(EXTERNAL, named[0].class_name, address, "getter symbol")
        return found

    def link(self, direct: int, getter: int) -> ClassRef:
        return self.getter(getter) if getter else self.pointer(direct)

    def superclass(self, parsed: ParsedMetaObject) -> ClassRef:
        record = parsed.record
        if record.layout is Layout.QT6_INDIRECT and record.super_getter:
            return self.getter(record.super_getter)
        if record.superdata:
            return self.pointer(record.superdata)
        dynamic = self.runtime_links and record.layout is Layout.QT5 and self.image.is_writable(record.address)
        if dynamic and not parsed.moc.flags & C.PROPERTY_ACCESS_IN_STATIC_METACALL and parsed.class_name != "QObject":
            return ClassRef(RUNTIME, "", record.address, "dynamic initializer")
        return ClassRef(NONE)

    def related(self, parsed: ParsedMetaObject) -> Tuple[ClassRef, ...]:
        """The related meta objects of ``parsed`` (cut once the analysis-wide cap is reached).

        The links of one array are resolved once and shared by every record
        that points at it (:class:`model.ClassRef` is immutable).
        """
        record = parsed.record
        if not record.related:
            return ()
        key = (record.related, record.layout)
        refs = self._related.get(key)
        if refs is None:
            if self.related_left <= 0:
                self._related_cut()
                return ()
            refs = self._related[key] = self._resolve_related(parsed)
        if len(refs) > self.related_left:
            refs = refs[:self.related_left]
            self._related_cut()
        self.related_left -= len(refs)
        return refs

    def _resolve_related(self, parsed: ParsedMetaObject) -> Tuple[ClassRef, ...]:
        """The links of the related array of ``parsed``, at most one more than the allowance left.

        One more than the allowance tells :meth:`related` that the array is
        cut; once it is, the allowance is spent, so no later record needs the
        links that were never resolved.  An array cut short keeps the links
        read before the cut; one that runs off the mapped memory ends with an
        unknown link marking the unreadable rest.
        """
        record = parsed.record
        pairs, problem = read_related_partial(self.image, record)
        refs = tuple(self.link(direct, getter) for direct, getter in pairs[:self.related_left + 1])
        if problem is None:
            return refs
        self._cut_arrays += 1
        if self._cut_arrays <= MAX_CUT_NOTES:
            self._notes.append(f"related meta objects of {parsed.class_name} at {record.related:#x}: at least "
                               f"{len(pairs)} links, later ones not read ({problem})")
        if problem.endswith("not mapped"):
            refs += (ClassRef(UNKNOWN, "", record.related, "unreadable related meta objects"),)
        return refs

    def _related_cut(self) -> None:
        if not self._cap_noted:
            self._cap_noted = True
            self._notes.append(f"related meta objects beyond the first {self.related_limit} links of this analysis "
                              "were not resolved")
