"""Find and decode every Qt meta object of a binary.

:func:`analyze_image` combines the RTTI-free search of :mod:`scan` with the
symbols a binary keeps (the imported ``staticMetaObject`` of every external
base class, and any local ``X::staticMetaObject`` names) and with the links
between meta objects:

* every slot that holds the address of a candidate data array is tried as
  the ``data`` field of a ``QMetaObject`` in each layout the data's revision
  allows, and kept when the record, its string table and its data array
  validate;
* every slot that holds the address of an imported ``staticMetaObject`` is
  tried as the superclass field of a record (this finds classes whose data
  array lies outside the searched ranges);
* local ``staticMetaObject`` symbols are tried directly;
* superclass pointers, getter targets and related meta objects that lead to
  unparsed addresses inside the binary are followed.

Every parse of one analysis shares a :class:`budget.WorkBudget`, so the total
work stays bounded however many candidates a crafted binary holds, and
cancellation is checked before each attempt.  Code means executable memory
that is not writable: data in a read-write-execute segment is searched like
other data.

A record the search reached through more than one layout is decided by the
evidence (a superclass "pointer" into code is a Windows getter) and then by
the layout most other classes of the binary use.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import constants as C
from .budget import WorkBudget
from .errors import AnalysisCancelled, ParseError
from .getters import DIRECT, decode_getter
from .memory import MemoryImage
from .metaobject import (MAX_TOTAL_RELATED, Layout, MetaObjectRecord, ParseCache, ParsedMetaObject,
                         layouts_for_revision, parse_meta_object, read_related_partial)
from .model import QtClass, QtMetadata
from .resolve import Resolver
from .scan import MAX_POINTER_SLOTS, find_headers, find_pointer_slots
from .symbols import DATA, FUNCTION, SymbolTable

__all__ = ["AnalysisOptions", "analyze_image", "layouts_for_format", "parse_class_at"]

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]
ALL_LAYOUTS: Tuple[Layout, ...] = (Layout.QT5, Layout.QT6, Layout.QT6_INDIRECT)
#: Rounds of the subclass-link search (each scans the data regions once).  Real binaries need one
#: or two, because the header search finds nearly every class; the cap keeps a crafted chain of
#: classes reachable only through subclass links from forcing one scan per class.
MAX_LINK_ROUNDS = 64
#: Distinct rejection reasons the search counts (later new reasons are counted under OTHER_REASON).
MAX_REASON_KINDS = 64
#: Rejection reasons kept in the result (the most common first).
MAX_REASONS_KEPT = 10
OTHER_REASON = "other reasons"
MAX_REASON_CHARS = 120
#: Characters of a rejection message normalized (a longer message is cut; a quote left open there counts as a value).
MAX_REASON_INPUT = 4096
#: Quoted values (``repr`` escapes included, an unterminated quote runs to the end), hex and decimal numbers.
_REASON_VALUES = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|0x[0-9a-fA-F]+|\d+|['\"].*", re.S)


def rejection_reason(message: str) -> str:
    """``message`` with its numbers and quoted names replaced by ``N``, so the same check groups together.

    The values are replaced before the text is clipped, so a long quoted name
    is replaced whole instead of being cut open.
    """
    text = _REASON_VALUES.sub("N", message[:MAX_REASON_INPUT])
    return text if len(text) <= MAX_REASON_CHARS else text[:MAX_REASON_CHARS - 3] + "..."
BUDGET_NOTE = ("the analysis stopped decoding meta objects after its work budget was spent; later candidates "
               "were not decoded")


@dataclass(frozen=True)
class AnalysisOptions:
    """``layouts`` limits the record layouts tried (see :func:`layouts_for_format`).

    ``runtime_links`` (Windows binaries) reports a null Qt 5 superclass pointer
    in writable data as a link written at run time instead of "no superclass".
    """

    scan: bool = True
    follow_links: bool = True
    layouts: Optional[Tuple[Layout, ...]] = None
    allow_newer: bool = False
    max_classes: int = 50_000
    runtime_links: bool = False


def _is_code(image: MemoryImage, addr: int) -> bool:
    """``addr`` is code: executable and not writable (a read-write-execute segment holds data too)."""
    return image.is_executable(addr) and not image.is_writable(addr)


def layouts_for_format(view_type: str) -> Optional[Tuple[Layout, ...]]:
    """The layouts a binary format can hold: Windows Qt 6 uses superclass getters, nothing else does."""
    name = (view_type or "").lower()
    if name in ("pe", "coff", "te"):
        return (Layout.QT5, Layout.QT6_INDIRECT)
    if name in ("elf", "mach-o", "macho", "mach-o fat", "universal"):
        return (Layout.QT5, Layout.QT6)
    return None


class _Search:
    def __init__(self, image: MemoryImage, symbols: SymbolTable, options: AnalysisOptions, arch: Optional[str],
                 should_cancel: Cancelled) -> None:
        self.image = image
        self.symbols = symbols
        self.options = options
        self.arch = arch
        self.should_cancel = should_cancel
        self.allowed = options.layouts or ALL_LAYOUTS
        self.tried: Set[Tuple[int, Layout]] = set()
        self.candidates: Dict[int, List[Tuple[ParsedMetaObject, str]]] = {}
        self.order: List[int] = []
        self.rejected = 0
        self.reasons: Dict[str, int] = {}  # bounded: at most MAX_REASON_KINDS keys plus OTHER_REASON
        self.cache: ParseCache = {}
        self.notes: List[str] = []
        self.budget = WorkBudget()
        self.budget_noted = False
        # related arrays already followed (their targets were tried), and the links the search may still follow
        self.related_seen: Set[Tuple[int, Layout]] = set()
        self.related_limit = MAX_TOTAL_RELATED
        self.related_left = self.related_limit
        self.related_noted = False

    def check(self) -> None:
        if self.should_cancel is not None and self.should_cancel():
            raise AnalysisCancelled("analysis cancelled")

    def attempt(self, address: int, layouts: Sequence[Layout], how: str) -> None:
        self.check()
        for layout in layouts:
            if layout not in self.allowed or (address, layout) in self.tried or address < 0:
                continue
            self.tried.add((address, layout))
            try:
                parsed = parse_meta_object(self.image, address, layout, allow_newer=self.options.allow_newer,
                                           cache=self.cache, budget=self.budget)
            except ParseError as exc:
                self.rejected += 1
                self.count_reason(exc.reason)
                if self.budget.spent is not None and not self.budget_noted:
                    self.budget_noted = True
                    self.notes.append(BUDGET_NOTE)
                continue
            if parsed.record.data not in self.candidates:
                self.order.append(parsed.record.data)
            self.candidates.setdefault(parsed.record.data, []).append((parsed, how))

    def count_reason(self, message: str) -> None:
        message = rejection_reason(message)
        key = message if message in self.reasons or len(self.reasons) < MAX_REASON_KINDS else OTHER_REASON
        self.reasons[key] = self.reasons.get(key, 0) + 1

    def top_reasons(self) -> Tuple[Tuple[str, int], ...]:
        ranked = sorted(self.reasons.items(), key=lambda item: (-item[1], item[0]))
        return tuple(ranked[:MAX_REASONS_KEPT])

    def score(self, parsed: ParsedMetaObject, majority: Optional[Layout]) -> Tuple[int, int, int]:
        """Evidence for a candidate; ties go to the layout most records use, then to the direct layouts."""
        record = parsed.record
        value = 0
        if record.layout is Layout.QT6_INDIRECT and record.super_getter:
            value += 4
        if record.layout is Layout.QT6 and record.superdata and _is_code(self.image, record.superdata):
            value -= 4
        if self.symbols.meta_class_at(record.address) is not None:
            value += 2
        return value, 1 if record.layout is majority else 0, 0 if record.layout is Layout.QT6_INDIRECT else 1

    def choose(self) -> Dict[int, Tuple[ParsedMetaObject, str]]:
        """One record per data array (and per record address).

        A data array reached through one layout only, or whose candidates the
        evidence separates, votes for its layout; ties go to the majority.
        """
        votes: List[Layout] = []
        for entries in self.candidates.values():
            ranked = sorted(entries, key=lambda e: self.score(e[0], None)[0], reverse=True)
            if len({e[0].record.address for e in entries}) == 1 or \
                    self.score(ranked[0][0], None)[0] > self.score(ranked[1][0], None)[0]:
                if ranked[0][0].record.layout is not Layout.QT5:
                    votes.append(ranked[0][0].record.layout)
        majority = max(set(votes), key=lambda layout: (votes.count(layout), layout.value)) if votes else None
        chosen: Dict[int, Tuple[ParsedMetaObject, str]] = {}
        for entries in self.candidates.values():
            best = max(entries, key=lambda e: (self.score(e[0], majority), -e[0].record.address))
            address = best[0].record.address
            if address not in chosen or self.score(best[0], majority) > self.score(chosen[address][0], majority):
                chosen[address] = best
        return chosen

    def _adopt(self, chosen: Dict[int, Tuple[ParsedMetaObject, str]], before: int,
               found: List[ParsedMetaObject]) -> None:
        """Choose the data arrays first decoded after the first ``before`` ones."""
        for data in self.order[before:]:
            new = self.candidates[data][0]
            if new[0].record.address not in chosen:
                chosen[new[0].record.address] = new
                found.append(new[0])

    def follow(self, chosen: Dict[int, Tuple[ParsedMetaObject, str]]) -> Dict[int, Tuple[ParsedMetaObject, str]]:
        """Follow superclass and related links up, then the links of other records down to the found ones."""
        self.up(chosen, [entry[0] for entry in chosen.values()])
        searched: Set[int] = set()
        rounds = 0
        while True:
            targets = set(chosen) - searched
            if not targets:
                return chosen
            if rounds == MAX_LINK_ROUNDS:
                self.notes.append(f"the search for subclasses stopped after {MAX_LINK_ROUNDS} rounds; meta objects "
                                  "reachable only through deeper subclass links were not followed")
                return chosen
            rounds += 1
            searched |= targets
            found: List[ParsedMetaObject] = []
            for slot, value in find_pointer_slots(self.image, targets, should_cancel=self.should_cancel,
                                                  max_hits=MAX_POINTER_SLOTS, notes=self.notes):
                if slot in chosen:
                    continue
                before = len(self.order)
                family = [layout for layout in layouts_for_revision(chosen[value][0].moc.revision)
                          if layout is not Layout.QT6_INDIRECT]
                self.attempt(slot, family, "subclass link")
                self._adopt(chosen, before, found)
            if not found:
                return chosen
            self.up(chosen, list(found))

    def related_links(self, record: MetaObjectRecord) -> Tuple[Tuple[int, int], ...]:
        """The related links of ``record`` still to follow.

        An array already followed (records may share one) gives nothing: its
        targets were tried in the same layouts.  The links followed over the
        whole search are capped at :data:`metaobject.MAX_TOTAL_RELATED`.  An
        array cut short gives the links read before the cut (the resolver
        notes the cut for the classes it keeps).
        """
        key = (record.related, record.layout)
        if not record.related or key in self.related_seen:
            return ()
        self.related_seen.add(key)
        related: Tuple[Tuple[int, int], ...] = ()
        if self.related_left > 0:  # once the allowance is spent, arrays are not even read
            related = read_related_partial(self.image, record)[0]
            if len(related) <= self.related_left:
                self.related_left -= len(related)
                return related
        related = related[:self.related_left]
        self.related_left -= len(related)
        if not self.related_noted:
            self.related_noted = True
            self.notes.append(f"the search followed the first {self.related_limit} related meta-object links; "
                              "later related links were not followed")
        return related

    def up(self, chosen: Dict[int, Tuple[ParsedMetaObject, str]], queue: List[ParsedMetaObject]) -> None:
        while queue:
            self.check()
            parsed = queue.pop()
            family = layouts_for_revision(parsed.moc.revision)
            targets: List[Tuple[int, str]] = []
            record = parsed.record
            if record.superdata:
                targets.append((record.superdata, "superclass link"))
            if record.super_getter:
                found = decode_getter(self.image, record.super_getter, self.arch)
                if found is not None and found.kind == DIRECT:
                    targets.append((found.address, "superclass getter"))
            for direct, getter in self.related_links(record):
                if direct:
                    targets.append((direct, "related link"))
                if getter:
                    found = decode_getter(self.image, getter, self.arch)
                    if found is not None and found.kind == DIRECT:
                        targets.append((found.address, "related getter"))
            for target, how in targets:
                if target in chosen or not self.image.is_mapped(target, self.image.ptrsize) or \
                        _is_code(self.image, target):
                    continue
                before = len(self.order)
                self.attempt(target, family, how)
                self._adopt(chosen, before, queue)


def analyze_image(image: MemoryImage, *, symbols: Optional[SymbolTable] = None,
                  scan_ranges: Optional[Sequence[Tuple[int, int]]] = None,
                  options: AnalysisOptions = AnalysisOptions(), arch: Optional[str] = None,
                  progress: Progress = None, should_cancel: Cancelled = None) -> QtMetadata:
    """Every meta object of ``image``, with superclasses and related meta objects resolved.

    ``scan_ranges`` limits the header search (the adapter passes the data
    sections); the pointer search always covers every region that is not code.
    ``arch`` (``x86_64``, ``x86``, ``aarch64``) selects the getter decoder.
    Raises :class:`AnalysisCancelled` when ``should_cancel`` returns true.
    """
    symbols = symbols if symbols is not None else SymbolTable()
    search = _Search(image, symbols, options, arch, should_cancel)
    cuts = {id(region): cut for region, cut in image.trimmed}
    warnings: List[str] = [f"region {r.name or hex(r.start)} overlaps another and was ignored" if id(r) not in cuts
                           else f"region {r.name or hex(r.start)}: its first {cuts[id(r)]} bytes overlap another "
                           "region and were ignored" for r in image.dropped]

    def report(text: str) -> None:
        if progress is not None:
            progress(text)

    headers: Dict[int, int] = {}
    if options.scan:
        report("Searching for moc data arrays")
        max_revision = 0x1F if options.allow_newer else C.MAX_KNOWN_REVISION
        headers = find_headers(image, scan_ranges, max_revision=max_revision, should_cancel=should_cancel)
    meta_symbols = symbols.meta_symbols()
    roots = {symbol.address for meta, symbol in meta_symbols if not meta.getter}
    report(f"Searching for meta objects ({len(headers)} candidate data arrays)")
    hits = find_pointer_slots(image, set(headers) | roots, should_cancel=should_cancel, max_hits=MAX_POINTER_SLOTS,
                              per_value=set(headers) - roots, notes=search.notes)
    ptr = image.ptrsize
    for index, (slot, value) in enumerate(hits):
        if not index & 0x3FF:
            search.check()
        if value in headers:
            for layout in layouts_for_revision(headers[value]):
                search.attempt(slot - layout.data_slot * ptr, (layout,), "search")
        if value in roots:
            search.attempt(slot, ALL_LAYOUTS, "superclass symbol")
    for meta, symbol in meta_symbols:
        if not meta.getter and symbol.kind in (DATA, FUNCTION) and image.is_mapped(symbol.address, ptr) and \
                not _is_code(image, symbol.address):
            search.attempt(symbol.address, ALL_LAYOUTS, "symbol")
    chosen = search.choose()
    if options.follow_links:
        chosen = search.follow(chosen)
    warnings.extend(search.notes)  # cap and limit notes come before the per-class warnings, which may be many
    search.cache.clear()  # the decoded tables live on in the chosen records
    if len(chosen) > options.max_classes:
        warnings.append(f"{len(chosen)} meta objects were found; only the first {options.max_classes} are kept")
        chosen = dict(sorted(chosen.items())[:options.max_classes])
    report(f"Resolving the superclasses of {len(chosen)} classes")
    objects = {address: entry[0] for address, entry in chosen.items()}
    resolver = Resolver(image, symbols, objects, arch, options.runtime_links)
    classes = []
    class_warnings: List[str] = []
    for address in sorted(objects):
        search.check()
        parsed, how = chosen[address]
        classes.append(QtClass(parsed, resolver.superclass(parsed), resolver.related(parsed), how))
        class_warnings.extend(f"{parsed.class_name}: {text}" for text in parsed.moc.warnings)
    warnings.extend(resolver.notes)
    warnings.extend(class_warnings)
    names: Dict[str, int] = {}
    for cls in classes:
        names[cls.name] = names.get(cls.name, 0) + 1
    warnings.extend(f"{name} has {count} meta objects in this binary" for name, count in sorted(names.items())
                    if count > 1)
    stats = (("candidate data arrays", len(headers)), ("pointer slots", len(hits)),
             ("records rejected", search.rejected), ("classes", len(classes)))
    return QtMetadata(tuple(classes), image.ptrsize, image.big_endian, tuple(warnings), stats, search.top_reasons())


def parse_class_at(image: MemoryImage, address: int, *, symbols: Optional[SymbolTable] = None,
                   layouts: Optional[Sequence[Layout]] = None, arch: Optional[str] = None,
                   known: Optional[Dict[int, ParsedMetaObject]] = None, runtime_links: bool = False,
                   should_cancel: Cancelled = None) -> QtClass:
    """Decode the meta object at ``address`` (an explicit request: the checks are lenient).

    Each layout is tried strictly first, then leniently (revisions above 13
    are read with the revision 13 rules); the first that decodes wins.  The
    attempts share one :class:`budget.WorkBudget` and one parse cache, like
    the attempts of an analysis, and ``should_cancel`` is checked before each.
    Raises :class:`ParseError` listing every layout's failure.
    """
    symbols = symbols if symbols is not None else SymbolTable()
    failures: List[str] = []
    cache: ParseCache = {}
    budget = WorkBudget()
    for strict in (True, False):
        for layout in layouts or ALL_LAYOUTS:
            if should_cancel is not None and should_cancel():
                raise AnalysisCancelled("parse cancelled")
            try:
                parsed = parse_meta_object(image, address, layout, strict=strict, allow_newer=not strict,
                                           cache=cache, budget=budget)
            except ParseError as exc:
                failures.append(f"{layout.label}{'' if strict else ' (lenient)'}: {exc}")
                continue
            objects = dict(known or {})
            objects[address] = parsed
            resolver = Resolver(image, symbols, objects, arch, runtime_links)
            return QtClass(parsed, resolver.superclass(parsed), resolver.related(parsed), "address")
    raise ParseError("no meta object at this address: " + "; ".join(failures), address)
