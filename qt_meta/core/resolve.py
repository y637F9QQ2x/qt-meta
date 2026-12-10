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

from typing import Dict, Mapping, Optional, Tuple

from . import constants as C
from .errors import ParseError
from .getters import DIRECT, NULL, decode_getter
from .memory import MemoryImage
from .metaobject import Layout, ParsedMetaObject, read_related
from .model import EXTERNAL, INTERNAL, NONE, RUNTIME, UNKNOWN, ClassRef
from .symbols import EXTERNAL as SYM_EXTERNAL
from .symbols import IMPORT_FUNCTION, IMPORT_SLOT, SymbolTable

__all__ = ["Resolver"]


class Resolver:
    """Resolves links against the recovered meta objects (by address) and the symbols."""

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
        try:
            pairs = read_related(self.image, parsed.record)
        except ParseError:
            return (ClassRef(UNKNOWN, "", parsed.record.related, "unreadable related meta objects"),)
        return tuple(self.link(direct, getter) for direct, getter in pairs)
