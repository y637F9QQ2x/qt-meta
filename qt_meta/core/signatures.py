"""Method signatures: matching keys and the ``SIGNAL()``/``SLOT()`` strings code passes to Qt.

``SIGNAL(valueChanged(int))`` compiles to the string ``"2valueChanged(int)"``
and ``SLOT(show(int))`` to ``"1show(int)"`` (``METHOD()`` uses ``"0"``); debug
builds append the source location after the terminator
(``"2valueChanged(int)\\0main.cpp:12"``).  Qt matches such a string against
the normalized signatures in the meta objects.  :func:`signature_key`
reduces both sides to a key that ignores what normalization ignores
(whitespace, ``const`` on values and references, ``struct``/``class``/
``enum`` keywords) and unifies the integer typedefs Qt treats as the same
built-in type, so ``valueChanged(const QString &)`` finds
``valueChanged(QString)``.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, MutableMapping, Optional, Sequence, Tuple

from .errors import AnalysisCancelled
from .memory import MemoryImage

__all__ = ["CODE_KINDS", "MAX_KEYED_CHARS", "MAX_SIGNAL_STRINGS", "SignalSlotString", "find_signal_slot_strings",
           "parse_signal_slot", "signature_key", "split_signature", "type_key"]

#: The leading code of a SIGNAL()/SLOT()/METHOD() string.
CODE_KINDS = {"0": "method", "1": "slot", "2": "signal"}
_STRING = re.compile(r"([012])([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*")
_LOCATION = re.compile(rb"[\x21-\x7e][\x20-\x7e]{0,500}:\d{1,7}")
#: A SIGNAL()/SLOT()/METHOD() string with its NUL.  Every part is bounded, so the longest match is
#: known and the windowed search can overlap its windows by exactly that much (SIGNAL()/SLOT()
#: never produce identifiers over 1 KiB or whitespace runs over 64 bytes).
_SCAN = re.compile(rb"(?<![\x20-\x7e])[012][A-Za-z_][A-Za-z0-9_]{0,1023}[ \t\n\r\f\v]{0,64}\([\x20-\x7e]{0,400}?\)"
                   rb"[ \t\n\r\f\v]{0,64}\x00")
#: The longest match of :data:`_SCAN`: code, first character, 1023 more, whitespace, ``(``, 400
#: characters, ``)``, whitespace and the NUL.
_SCAN_LONGEST = 1 + 1 + 1023 + 64 + 1 + 400 + 1 + 64 + 1
_KEYWORDS = re.compile(r"\b(?:struct|class|enum|typename|const|volatile)\b")
#: Spellings of the built-in types Qt treats as one (the key uses the first).
_SYNONYMS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("uint", ("unsignedint", "unsigned", "quint32")),
    ("int", ("signedint", "qint32", "signed")),
    ("ulong", ("unsignedlong", "unsignedlongint")),
    ("long", ("longint", "signedlong")),
    ("ushort", ("unsignedshort", "quint16", "unsignedshortint")),
    ("short", ("qint16", "shortint", "signedshort")),
    ("uchar", ("unsignedchar", "quint8")),
    ("signedchar", ("qint8",)),
    ("qulonglong", ("unsignedlonglong", "quint64", "unsignedlonglongint", "qulonglong")),
    ("qlonglong", ("longlong", "qint64", "longlongint", "signedlonglong")),
    ("double", ("qreal",)),
    ("QList<QVariant>", ("QVariantList",)),
    ("QMap<QString,QVariant>", ("QVariantMap",)),
    ("QHash<QString,QVariant>", ("QVariantHash",)),
    ("QList<QString>", ("QStringList",)),
    ("QList<QByteArray>", ("QByteArrayList",)),
)
_CANONICAL = {alias: canonical for canonical, aliases in _SYNONYMS for alias in aliases}
#: Template arguments nested deeper than this are compared as written (no real signature nests
#: this deep; the cap keeps a crafted type name from exhausting the recursion limit).
MAX_TEMPLATE_DEPTH = 32
#: SIGNAL()/SLOT() strings one search returns at most (real binaries hold thousands; the cap keeps a
#: crafted section of short look-alike strings from exhausting memory and the per-string lookups).
MAX_SIGNAL_STRINGS = 1 << 18
#: Type names longer than this are keyed as written, less their whitespace (no template recursion).  No
#: real type name comes close, and a SIGNAL()/SLOT() string holds at most 400 characters of arguments.
MAX_KEYED_CHARS = 4096
#: The characters that open or close a bracket or separate arguments.
_SPECIAL = re.compile(r"[<>()\[\],]")
_OPENERS = "<(["
_SIGNATURE = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*")


def _split_top(text: str) -> List[str]:
    """``text`` split at the commas outside ``<>``, ``()`` and ``[]``.

    Only the brackets and commas are visited (the characters between them are
    skipped by a regular expression), and text without a comma is not scanned.
    """
    if "," not in text:
        return [text]
    parts: List[str] = []
    depth = 0
    start = 0
    for match in _SPECIAL.finditer(text):
        char = match.group()
        if char == ",":
            if not depth:
                parts.append(text[start:match.start()])
                start = match.end()
        elif char in _OPENERS:
            depth += 1
        else:
            depth -= 1
    parts.append(text[start:])
    return parts


class _Brackets:
    """Where the ``<`` and the commas of one type name are, with their bracket depths (one pass).

    ``depth_after[i]`` is the depth just after the ``<`` at ``i`` (``<``,
    ``(`` and ``[`` open, ``>``, ``)`` and ``]`` close) and ``commas[d]`` the
    positions of the commas at depth ``d``, in order.  The commas that split
    the arguments between a ``<`` and a ``>`` are then found by bisection, so
    no part of the name is scanned again at each template level.
    """

    __slots__ = ("text", "depth_after", "commas")

    def __init__(self, text: str) -> None:
        self.text = text
        self.depth_after: Dict[int, int] = {}
        self.commas: Dict[int, List[int]] = {}
        depth = 0
        for match in _SPECIAL.finditer(text):
            char = match.group()
            if char == ",":
                self.commas.setdefault(depth, []).append(match.start())
            elif char in _OPENERS:
                depth += 1
                if char == "<":
                    self.depth_after[match.start()] = depth
            else:
                depth -= 1


def type_key(name: str) -> str:
    """A key for the type ``name`` that equals the key of every spelling Qt normalizes alike.

    The template arguments are keyed recursively (down to
    :data:`MAX_TEMPLATE_DEPTH` levels) from one scan of the name, so the work
    grows with the length of the name, not with its length times its depth.
    A name longer than :data:`MAX_KEYED_CHARS` is keyed as written, less its
    whitespace.
    """
    if len(name) > MAX_KEYED_CHARS:
        return "".join(name.split())
    text = _KEYWORDS.sub(" ", name).replace("&", " ")
    if "<" not in text:
        return _finish("".join(text.split()))
    return _part_key(_Brackets(text), 0, len(text), 0)


def _part_key(brackets: _Brackets, start: int, end: int, depth: int) -> str:
    """The key of ``brackets.text[start:end]``, a type at template level ``depth``.

    The part is split as written: the text before its first ``<``, the
    arguments up to its last ``>`` (at the commas of the outermost level), and
    the rest; without a ``>`` after the first ``<`` the arguments are empty and
    the rest is everything after the ``<``.
    """
    text = brackets.text
    first = text.find("<", start, end)
    if first < 0 or depth >= MAX_TEMPLATE_DEPTH:
        return _finish("".join(text[start:end].split()))
    last = text.rfind(">", first + 1, end)
    inner_end, tail = (last, last + 1) if last >= 0 else (first + 1, first + 1)
    cuts = brackets.commas.get(brackets.depth_after[first], [])
    low = bisect.bisect_left(cuts, first + 1)
    high = bisect.bisect_left(cuts, inner_end, low)
    args: List[str] = []
    piece = first + 1
    for position in range(low, high):
        args.append(_part_key(brackets, piece, cuts[position], depth + 1))
        piece = cuts[position] + 1
    args.append(_part_key(brackets, piece, inner_end, depth + 1))
    head = "".join(text[start:first].split())
    rest = "".join(text[tail:end].split())
    return _finish(f"{head}<{','.join(args)}>{rest}")


def _finish(text: str) -> str:
    """``text`` (a type without whitespace) with the synonyms Qt treats as one built-in type unified."""
    base = text.rstrip("*")
    stars = len(text) - len(base)
    base = _CANONICAL.get(base, base)
    if base.startswith("QVector<"):
        base = "QList<" + base[len("QVector<"):]
    return base + "*" * stars


def split_signature(signature: str) -> Optional[Tuple[str, Tuple[str, ...]]]:
    """``("name", ("type", ...))`` of ``name(type,...)`` (``None`` when it is not one)."""
    match = _SIGNATURE.fullmatch(signature)
    if match is None:
        return None
    inner = match.group(2).strip()
    if not inner or inner == "void":
        return match.group(1), ()
    return match.group(1), tuple(part.strip() for part in _split_top(inner))


def signature_key(signature: str, cache: Optional[MutableMapping[str, str]] = None) -> str:
    """The matching key of ``name(types)``: ``valueChanged(const QString &)`` -> ``valueChanged(QString)``.

    ``cache`` (a dict the caller keeps) remembers the key of each type name,
    so a type that many signatures use is keyed once.
    """
    parts = split_signature(signature)
    if parts is None:
        return "".join(signature.split())
    name, types = parts
    if cache is None:
        return f"{name}({','.join(type_key(t) for t in types)})"
    keys: List[str] = []
    for text in types:
        key = cache.get(text)
        if key is None:
            key = cache[text] = type_key(text)
        keys.append(key)
    return f"{name}({','.join(keys)})"


@dataclass(frozen=True)
class SignalSlotString:
    """A ``SIGNAL()``/``SLOT()``/``METHOD()`` string at ``address``."""

    address: int
    code: str
    name: str
    signature: str
    location: str = ""

    @property
    def kind(self) -> str:
        return CODE_KINDS[self.code]

    @property
    def key(self) -> str:
        return signature_key(self.signature)

    @property
    def text(self) -> str:
        return f"{self.kind.upper()}({self.signature})"


def parse_signal_slot(raw: bytes, address: int = 0, following: bytes = b"") -> Optional[SignalSlotString]:
    """Parse a C string (without its NUL) as a SIGNAL/SLOT string; ``following`` are the bytes after the NUL."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = _STRING.fullmatch(text)
    if match is None or text.count("(") != text.count(")"):
        return None
    signature = f"{match.group(2)}({match.group(3).strip()})"
    location = ""
    found = _LOCATION.match(following.split(b"\0", 1)[0]) if following else None
    if found is not None and found.end() == len(following.split(b"\0", 1)[0]):
        location = found.group(0).decode("ascii")
    return SignalSlotString(address, match.group(1), match.group(2), signature, location)


def find_signal_slot_strings(image: MemoryImage, ranges: Optional[Sequence[Tuple[int, int]]] = None, *,
                             should_cancel: Optional[Callable[[], bool]] = None,
                             window: int = 1 << 20, max_strings: int = MAX_SIGNAL_STRINGS,
                             notes: Optional[List[str]] = None) -> List[SignalSlotString]:
    """Every SIGNAL/SLOT/METHOD string that starts in ``ranges``.

    The ranges are the data sections (on Mach-O, ``__cstring`` lies in the
    executable ``__TEXT`` segment); without ranges, all non-executable memory
    is searched.  At most ``max_strings`` strings are returned; when the cap
    stops the search, a note is appended to ``notes``.
    """
    out: List[SignalSlotString] = []
    executable = False if ranges is None and any(r.executable for r in image.regions) else None
    for region, lo, hi in image.ranges_in(ranges, executable=executable):
        data = region.data
        pos = lo - region.start
        end = hi - region.start
        while pos < end:
            if should_cancel is not None and should_cancel():
                raise AnalysisCancelled("search cancelled")
            stop = min(end, pos + window)
            # windows overlap by the longest match less one byte, so a string that starts in this
            # window is matched whole, and the result equals one search over the whole range
            for match in _SCAN.finditer(data, pos, min(len(data), stop + _SCAN_LONGEST - 1)):
                if match.start() >= stop:
                    break
                raw = match.group(0)[:-1]
                following = data[match.end():match.end() + 512]
                found = parse_signal_slot(raw, region.start + match.start(), following)
                if found is not None:
                    if len(out) >= max_strings:
                        if notes is not None:
                            notes.append(f"the search for SIGNAL()/SLOT() strings stopped after {max_strings} "
                                         "strings; later strings were not used")
                        return out
                    out.append(found)
            pos = stop
    return out
