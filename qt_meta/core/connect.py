"""Turn the uses of signals and slots in code into connection edges.

Two kinds of evidence are combined; both are best effort:

* **SIGNAL()/SLOT() strings** (reliable): ``"2valueChanged(int)"`` and
  ``"1show(int)"`` passed to one call are the arguments of one ``connect``
  (or ``disconnect``); the signal comes first in the argument list.  When
  the adapter knows the call and the argument position of each string (from
  the IL), the strings are paired exactly; otherwise an instruction that
  references a SIGNAL() string is paired with the nearest following one (in
  argument order: compilers that push arguments right to left reference the
  slot string first) that references another SIGNAL()/SLOT() string in the
  same function.  The signatures are matched against the methods of every
  recovered class.
* **Pointer-to-member connects**: ``connect(a, &A::sig, b, &B::slot)`` takes
  the addresses of both member functions.  An instruction that takes the
  address of a function known to be a signal, near one that takes the address
  of another known method, is paired with it.  The evaluation order of the
  arguments is up to the compiler, so the nearest method wins.  The
  ``qt_static_metacall`` functions are left out: their ``IndexOfMethod``
  branch compares a pointer with the address of every signal of the class,
  one after the other, which is no connection.

The adapter supplies the uses (from code references) and turns the edges into
cross-references and comments.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .model import QtClass
from .signatures import SignalSlotString, signature_key

__all__ = ["AddressUse", "ConnectEdge", "MethodIndex", "MethodRef", "StringUse", "pair_address_uses",
           "pair_string_uses"]

#: Largest distance (bytes) between the two references of one connect call.
MAX_STRING_GAP = 160
MAX_ADDRESS_GAP = 256
#: Above this many candidate methods a signature is reported as ambiguous.
MAX_CANDIDATES = 4


@dataclass(frozen=True)
class MethodRef:
    """A method of a recovered class, by class name and index in its method list."""

    class_name: str
    index: int
    kind: str
    signature: str

    @property
    def label(self) -> str:
        return f"{self.class_name}::{self.signature}"


class MethodIndex:
    """The methods of the recovered classes by signature key."""

    def __init__(self, classes: Iterable[QtClass]) -> None:
        self.by_key: Dict[str, List[MethodRef]] = {}
        for cls in classes:
            for method in cls.moc.methods:
                ref = MethodRef(cls.name, method.index, method.kind, method.signature)
                self.by_key.setdefault(signature_key(method.signature), []).append(ref)

    def lookup(self, signature: str, code: str) -> Tuple[MethodRef, ...]:
        """The methods ``signature`` can name for the SIGNAL/SLOT/METHOD ``code``, best kind first."""
        refs = self.by_key.get(signature_key(signature), [])
        order = {"2": ("signal",), "1": ("slot", "method", "signal"), "0": ("method", "slot", "signal")}[code]
        for kind in order:
            found = tuple(ref for ref in refs if ref.kind == kind)
            if found:
                return found
        return ()


@dataclass(frozen=True)
class StringUse:
    """``string`` referenced by the instruction at ``site`` in the function at ``function``.

    ``call`` and ``argument`` are the call instruction the string is passed to
    and its parameter index, when the adapter could tell (``None`` otherwise).
    """

    function: int
    site: int
    string: SignalSlotString
    call: Optional[int] = None
    argument: Optional[int] = None


@dataclass(frozen=True)
class AddressUse:
    """The instruction at ``site`` in ``function`` takes the address of the method function ``target``."""

    function: int
    site: int
    target: int


@dataclass(frozen=True)
class ConnectEdge:
    """One connection: the sender signal and the receiving method (each with candidates)."""

    kind: str
    function: int
    site: int
    signal_text: str
    slot_text: str
    signals: Tuple[MethodRef, ...] = ()
    slots: Tuple[MethodRef, ...] = ()
    location: str = ""
    sites: Tuple[int, ...] = ()

    @property
    def signal(self) -> Optional[MethodRef]:
        return self.signals[0] if len(self.signals) == 1 else None

    @property
    def slot(self) -> Optional[MethodRef]:
        return self.slots[0] if len(self.slots) == 1 else None

    def _side(self, refs: Tuple[MethodRef, ...], text: str) -> str:
        if len(refs) == 1:
            return refs[0].label
        if not refs:
            return f"{text} (not in a recovered class)"
        if len(refs) > MAX_CANDIDATES:
            return f"{text} (ambiguous: {len(refs)} classes)"
        return f"{text} (one of {', '.join(ref.class_name for ref in refs)})"

    def describe(self) -> str:
        how = "connect" if self.kind == "string" else "connect (pointer to member)"
        text = f"{how}: {self._side(self.signals, self.signal_text)} -> {self._side(self.slots, self.slot_text)}"
        return text + (f" [{self.location}]" if self.location else "")


def _edge(first: StringUse, second: StringUse, index: MethodIndex) -> ConnectEdge:
    signal, slot = first.string, second.string
    return ConnectEdge("string", first.function, first.site, signal.text, slot.text,
                       index.lookup(signal.signature, signal.code), index.lookup(slot.signature, slot.code),
                       signal.location or slot.location, tuple(sorted((first.site, second.site))))


def _pair_in_order(ordered: Sequence[StringUse], index: MethodIndex, edges: List[ConnectEdge],
                   unpaired: List[StringUse], max_gap: Optional[int]) -> None:
    """Pair each SIGNAL() use of ``ordered`` with the next unpaired use of its function (within ``max_gap``)."""
    used = [False] * len(ordered)
    for i, first in enumerate(ordered):
        if used[i]:
            continue
        if first.string.code == "2":
            for j in range(i + 1, len(ordered)):
                second = ordered[j]
                if second.function != first.function or (max_gap is not None and
                                                          abs(second.site - first.site) > max_gap):
                    break
                if used[j] or (second.site, second.string.address, second.argument) == \
                        (first.site, first.string.address, first.argument):
                    continue  # the same reference reported twice
                used[i] = used[j] = True
                edges.append(_edge(first, second, index))
                break
        if not used[i]:
            unpaired.append(first)
            used[i] = True


def pair_string_uses(uses: Sequence[StringUse], index: MethodIndex, max_gap: int = MAX_STRING_GAP, *,
                     sender_first: bool = True) -> Tuple[List[ConnectEdge], List[StringUse]]:
    """Pair each SIGNAL() use with the SLOT()/SIGNAL() use that is the next argument of the same call.

    Uses with a known ``call`` are grouped by call and paired in argument
    order (exact).  The others are paired by position: with
    ``sender_first`` (arguments set up left to right) a SIGNAL() use takes
    the next use of its function within ``max_gap`` bytes, otherwise (right
    to left, as 32-bit x86 pushes them) the previous one.

    Returns the edges and the uses that were not paired (still worth a
    comment and cross-references of their own), both in address order.
    """
    edges: List[ConnectEdge] = []
    unpaired: List[StringUse] = []
    calls: Dict[Tuple[int, int], List[StringUse]] = {}
    positional: List[StringUse] = []
    for use in uses:
        if use.call is not None:
            calls.setdefault((use.function, use.call), []).append(use)
        else:
            positional.append(use)
    for group in calls.values():
        group.sort(key=lambda use: (use.argument if use.argument is not None else 1 << 30, use.site,
                                    use.string.address))
        _pair_in_order(group, index, edges, unpaired, None)
    positional.sort(key=lambda use: (use.function, use.site, use.string.address), reverse=not sender_first)
    _pair_in_order(positional, index, edges, unpaired, max_gap)
    edges.sort(key=lambda edge: (edge.function, edge.site, edge.sites))
    unpaired.sort(key=lambda use: (use.function, use.site, use.string.address))
    return edges, unpaired


def pair_address_uses(uses: Sequence[AddressUse], methods: Mapping[int, MethodRef],
                      max_gap: int = MAX_ADDRESS_GAP, *, skip_functions: Collection[int] = ()) -> List[ConnectEdge]:
    """Pair each use of a signal's address with the nearest use of another method's address.

    Uses inside ``skip_functions`` (the ``qt_static_metacall`` functions) are
    ignored.  Only the uses of one function within ``max_gap`` bytes are
    compared, so the work grows with the uses, not with their square.
    """
    by_function: Dict[int, List[AddressUse]] = {}
    for use in uses:
        if use.target in methods and use.function not in skip_functions:
            by_function.setdefault(use.function, []).append(use)
    edges: List[ConnectEdge] = []
    for function in sorted(by_function):
        ordered = sorted(by_function[function], key=lambda use: use.site)
        sites = [use.site for use in ordered]
        consumed = set()
        for i, use in enumerate(ordered):
            sender = methods[use.target]
            if i in consumed or sender.kind != "signal":
                continue
            best: Optional[int] = None
            best_rank: Tuple[int, int] = (2, 0)
            window = range(bisect.bisect_left(sites, use.site - max_gap), bisect.bisect_right(sites, use.site + max_gap))
            for j in window:
                other = ordered[j]
                if j == i or j in consumed or other.target == use.target:
                    continue
                rank = (0 if methods[other.target].kind != "signal" else 1, abs(other.site - use.site))
                if best is None or rank < best_rank:
                    best, best_rank = j, rank
            if best is None:
                continue
            other = ordered[best]
            consumed.update((i, best))
            receiver = methods[other.target]
            edges.append(ConnectEdge("pointer-to-member", function, min(use.site, other.site), sender.label,
                                     receiver.label, (sender,), (receiver,), "", tuple(sorted((use.site, other.site)))))
    return edges
