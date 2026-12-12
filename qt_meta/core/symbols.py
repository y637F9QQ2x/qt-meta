"""Symbols the analysis can use, and recognition of Qt meta-object symbol names.

A stripped binary still names what it imports: ``QObject::staticMetaObject``
(and the ``staticMetaObject`` of every other Qt class it derives from) is an
undefined symbol, reached through an extern placeholder, an import slot (a
GOT or IAT entry) or a copy in the executable's own data.  Those names tell
the analysis which external class a superclass pointer means.

Names are recognized in the raw Itanium (``_ZN7QObject16staticMetaObjectE``)
and MSVC (``?staticMetaObject@QObject@@2UQMetaObject@@B``) forms, with import
prefixes and leading underscores, and in demangled form
(``QObject::staticMetaObject``).  The Qt 6 Windows superclass getter
``QMetaObject::staticMetaObject<QObject::staticMetaObject>()`` names its class
in its template argument.

Recognition is linear in the length of the name, and names longer than
:data:`MAX_SYMBOL_NAME` are not read at all (real ``staticMetaObject`` and
getter names are far shorter).  Only ASCII digits count as length prefixes
and back-references.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

__all__ = ["EXTERNAL", "FUNCTION", "DATA", "IMPORT_FUNCTION", "IMPORT_SLOT", "ITANIUM", "MAX_SYMBOL_NAME", "MSVC",
           "MetaSymbol", "Symbol", "SymbolTable", "c_identifier", "is_activate_symbol", "is_strcmp_symbol",
           "mangling_scheme", "meta_class_from_symbol", "short_name"]

EXTERNAL = "external"
IMPORT_SLOT = "import-slot"
IMPORT_FUNCTION = "import-function"
DATA = "data"
FUNCTION = "function"
KINDS = (EXTERNAL, IMPORT_SLOT, IMPORT_FUNCTION, DATA, FUNCTION)

_META = "staticMetaObject"
_DEMANGLED = re.compile(r"(?:^|(?<=[\s*&(,<]))((?:[A-Za-z_]\w*::)+)staticMetaObject(?![\w<])")
_IMPORT_PREFIX = re.compile(r"^(?:__imp_|_imp_)_?")
_GETTER_HINTS = ("_ZN11QMetaObject16staticMetaObjectI", "??$staticMetaObject@", "QMetaObject::staticMetaObject<")
#: Longest length prefix of an Itanium source name (a longer digit run is not a mangled name).
_MAX_LENGTH_DIGITS = 6
#: Longest symbol name read for a class (moc does not support template Q_OBJECT classes, so real names
#: are far shorter).
MAX_SYMBOL_NAME = 4096
#: The import-thunk prefix alone (``__imp__ZN...`` keeps the mangled name's own underscore).
_IMPORT_THUNK = re.compile(r"^(?:__imp_|_imp_)")
#: C++ ABIs told apart by symbol mangling (:func:`mangling_scheme`).
ITANIUM = "itanium"
MSVC = "msvc"


@dataclass(frozen=True)
class Symbol:
    """A named address; ``kind`` is one of :data:`KINDS`."""

    address: int
    name: str
    kind: str = DATA


@dataclass(frozen=True)
class MetaSymbol:
    """A symbol that names a class's ``staticMetaObject`` (or the getter function of one)."""

    class_name: str
    getter: bool


def _ascii_digit(ch: str) -> bool:
    """``ch`` is ``0`` to ``9`` (``str.isdigit`` also accepts characters ``int`` rejects, such as superscripts)."""
    return "0" <= ch <= "9"


def _itanium_classes(name: str) -> Iterator[str]:
    """The classes of every ``_ZN<names>16staticMetaObjectE`` inside ``name``.

    A chain that yields nothing marks the positions it passed through as
    dead.  Chain positions only increase and a later start never reaches an
    earlier chain's first position, so a later chain that reaches a dead
    position would end the same way: it stops there, and the scan is linear.
    """
    dead: Set[int] = set()
    start = name.find("_ZN")
    while start >= 0:
        pos = start + 3
        parts: List[str] = []
        visited: List[int] = []
        yielded = False
        while pos < len(name) and _ascii_digit(name[pos]) and pos not in dead:
            visited.append(pos)
            end = pos
            while end < len(name) and _ascii_digit(name[end]):
                end += 1
            if end - pos > _MAX_LENGTH_DIGITS:
                break
            length = int(name[pos:end])
            part = name[end:end + length]
            if len(part) != length:
                break
            if part == _META and end + length < len(name) and name[end + length] == "E" and parts:
                yielded = True
                yield "::".join(parts)
                break
            parts.append(part)
            pos = end + length
        if not yielded:
            dead.update(visited)
        start = name.find("_ZN", start + 3)


def _msvc_scope(name: str, pos: int) -> Optional[str]:
    """The scopes after ``?staticMetaObject@`` at ``pos``: names ending in ``@`` or one-digit back-references."""
    seen = [_META]
    parts: List[str] = []
    while pos < len(name):
        ch = name[pos]
        if ch == "@":
            if parts and name.startswith("2U", pos + 1):
                return "::".join(reversed(parts))
            return None
        if _ascii_digit(ch):
            index = int(ch)
            if index >= len(seen):
                return None
            parts.append(seen[index])
            pos += 1
            continue
        end = name.find("@", pos)
        if end < 0 or any(c in "?$" for c in name[pos:end]):
            return None
        part = name[pos:end]
        seen.append(part)
        parts.append(part)
        pos = end + 1
    return None


def _msvc_class(name: str) -> Optional[str]:
    start = name.find("?staticMetaObject@")
    while start >= 0:
        found = _msvc_scope(name, start + len("?staticMetaObject@"))
        if found is not None:
            return found
        start = name.find("?staticMetaObject@", start + 1)
    return None


def meta_class_from_symbol(name: str) -> Optional[MetaSymbol]:
    """The class whose ``staticMetaObject`` the symbol ``name`` names (``None`` for other names).

    >>> meta_class_from_symbol("_ZN2fx6Worker16staticMetaObjectE")
    MetaSymbol(class_name='fx::Worker', getter=False)
    """
    if not name or len(name) > MAX_SYMBOL_NAME or _META not in name:
        return None
    getter = any(hint in name for hint in _GETTER_HINTS)
    for found in _itanium_classes(name):
        if found != "QMetaObject":
            return MetaSymbol(found, getter)
    found = _msvc_class(name)
    if found is not None:
        return MetaSymbol(found, getter)
    for match in _DEMANGLED.finditer(_IMPORT_PREFIX.sub("", name)):
        found = match.group(1)[:-2]
        if found and found != "QMetaObject":
            return MetaSymbol(found, getter)
    return None


def mangling_scheme(names: Iterable[str]) -> Optional[str]:
    """:data:`ITANIUM` or :data:`MSVC`: the C++ mangling most of ``names`` use (``None`` when none is mangled).

    The mangling tells the C++ ABI apart where the format does not: a Windows
    binary built with MinGW uses the Itanium C++ ABI, one built with MSVC (or
    clang-cl) the Microsoft one.
    """
    itanium = msvc = 0
    for name in names:
        bare = _IMPORT_THUNK.sub("", name)
        if bare.startswith(("_Z", "__Z")):
            itanium += 1
        elif bare.startswith("?") and "@@" in bare:
            msvc += 1
    if itanium > msvc:
        return ITANIUM
    return MSVC if msvc else None


def is_activate_symbol(name: str) -> bool:
    """``name`` is ``QMetaObject::activate`` (any overload, any mangling)."""
    return "_ZN11QMetaObject8activate" in name or "?activate@QMetaObject@@" in name or \
        "QMetaObject::activate" in name


def is_strcmp_symbol(name: str) -> bool:
    bare = name.lstrip("_")
    for prefix in ("imp_", "imp__"):
        if bare.startswith(prefix):
            bare = bare[len(prefix):].lstrip("_")
    return bare in ("strcmp", "strcmp@plt")


def short_name(qualified: str) -> str:
    """``Worker`` for ``fx::Worker``."""
    return qualified.rsplit("::", 1)[-1]


def c_identifier(qualified: str) -> str:
    """The identifier moc derives from a qualified class name: ``fx__Worker`` for ``fx::Worker``."""
    text = qualified.replace(":", "_")
    return "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in text) or "_"


class SymbolTable:
    """Symbols by address (several names may share one address); each name is recognized once."""

    def __init__(self, symbols: Iterable[Symbol] = ()) -> None:
        self._by_address: Dict[int, List[Symbol]] = {}
        self._meta: Dict[Symbol, Optional[MetaSymbol]] = {}
        for symbol in symbols:
            self._by_address.setdefault(symbol.address, []).append(symbol)
            if symbol not in self._meta:
                self._meta[symbol] = meta_class_from_symbol(symbol.name)

    def __len__(self) -> int:
        return sum(len(v) for v in self._by_address.values())

    def __iter__(self) -> Iterator[Symbol]:
        for address in sorted(self._by_address):
            yield from self._by_address[address]

    def at(self, address: int) -> Tuple[Symbol, ...]:
        return tuple(self._by_address.get(address, ()))

    def meta_class_at(self, address: int) -> Optional[Tuple[MetaSymbol, Symbol]]:
        """The class named by a ``staticMetaObject`` symbol at ``address``, with that symbol."""
        for symbol in self._by_address.get(address, ()):
            meta = self._meta[symbol]
            if meta is not None:
                return meta, symbol
        return None

    def meta_symbols(self) -> List[Tuple[MetaSymbol, Symbol]]:
        """Every symbol that names a ``staticMetaObject`` or a getter of one, in address order."""
        out = []
        for symbol in self:
            meta = self._meta[symbol]
            if meta is not None:
                out.append((meta, symbol))
        return out
