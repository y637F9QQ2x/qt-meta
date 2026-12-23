"""Reports, C++ declarations, comments and the JSON export of the recovered metadata.

Names from the binary are clipped to :data:`model.MAX_NAME_CHARS` characters
wherever they are printed, and the reports and the declarations text stop at
:data:`MAX_REPORT_CHARS` characters (the export keeps every class): a string
table may hold names of up to 1 MiB, which a report would otherwise repeat on
every line that mentions them (every constructor repeats the class name, every
NOTIFY clause the signal's name).  The export writes every string table once
and in full, and class infos (which are texts, not names: the D-Bus
introspection XML of an adaptor runs to several KiB) in full up to
:data:`MAX_EXPORT_INFO_CHARS` characters in all.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

from . import constants as C
from .connect import ConnectEdge
from .metacall import Binding
from .model import EXTERNAL, INTERNAL, MAX_NAME_CHARS, ClassRef, QtClass, QtMetadata, clip_name, clipped_method
from .moc import ClassInfo, Enumerator, Method, Property

__all__ = ["COMMENT_PREFIX", "MAX_EXPORT_INFO_CHARS", "MAX_NAME_CHARS", "MAX_REPORT_CHARS", "REPORT_TRUNCATED",
           "class_comment", "class_declaration", "declarations_text", "has_plugin_lines", "merge_comment",
           "metadata_export", "metadata_markdown", "metadata_plaintext", "metadata_summary", "revision_text",
           "strip_comment"]

COMMENT_PREFIX = "[qt-meta]"
#: Characters of class-info text (names and values longer than :data:`MAX_NAME_CHARS`) one export
#: writes in full: 16 MiB, far more than the class infos of a real binary (a D-Bus adaptor's
#: introspection XML is a few KiB).  Every class of a real binary has tables of its own; only
#: classes sharing one data array (a crafted binary) repeat a text without bound.  Past the cap a
#: longer text is clipped like a name and marked ``clipped``, and its full text stays in the export's
#: ``string_tables``.
MAX_EXPORT_INFO_CHARS = 1 << 24
#: Hard cap on the classes the Markdown report details (the export has all of them).
MAX_REPORT_CLASSES = 400
#: Hard cap on the connections one report lists (the export has all of them).
MAX_REPORT_EDGES = 500
#: Hard cap on the warnings one report lists (the export has all of them).
MAX_REPORT_WARNINGS = 200
#: Hard cap on the meta objects :func:`metadata_summary` lists (its ``classes`` is the full count).
MAX_SUMMARY_META_OBJECTS = 5000
#: Hard cap on the characters of one report or declarations text (the export has everything).
MAX_REPORT_CHARS = 1 << 22
REPORT_TRUNCATED = "Report truncated at 4 MiB; Export Metadata... writes every class."
#: The last line of a declaration cut short.
TRUNCATED_LINE = "// ... (truncated)"
_DECLARATIONS_HEADER = ("// Qt classes recovered from moc metadata. Accessor names in Q_PROPERTY follow the Qt\n"
                        "// naming convention unless the code revealed them; '= {}' marks a parameter with a\n"
                        "// default value (the value itself is not in the metadata).")


def has_plugin_lines(text: Optional[str]) -> bool:
    """``text`` has a ``[qt-meta]`` line (lines end at ``\\n`` only, as :func:`merge_comment` writes them)."""
    return any(line.startswith(COMMENT_PREFIX) for line in (text or "").split("\n"))


def strip_comment(text: Optional[str]) -> str:
    """``text`` without its ``[qt-meta]`` lines; every other character is kept as it is.

    Lines end at ``\\n`` only: a ``\\r``, ``\\x85`` or ``U+2028`` in the user's
    text is part of a line, and the text before and after the plugin lines
    (leading and trailing newlines included) is returned unchanged, so
    ``strip_comment(merge_comment(text, lines)) == text`` for any user text.
    """
    return "\n".join(line for line in (text or "").split("\n") if not line.startswith(COMMENT_PREFIX))


def _one_line(text: str) -> str:
    """``text`` with every line break ``str.splitlines`` knows replaced by a space (one comment line)."""
    return " ".join(text.splitlines()) if text else text


def merge_comment(existing: Optional[str], lines: Sequence[str]) -> str:
    """Replace the ``[qt-meta]`` lines of ``existing`` with ``lines``; keep the rest.

    Each of ``lines`` becomes exactly one ``[qt-meta]`` line (line breaks in a
    name from the binary are written as spaces), so a later merge or
    :func:`strip_comment` finds every line the plugin wrote.
    """
    kept = strip_comment(existing)
    new = "\n".join(f"{COMMENT_PREFIX} {_one_line(line)}" for line in lines)
    return f"{kept}\n{new}" if kept and new else (kept or new)


def revision_text(value: int, qt_major: int) -> str:
    """A revision as written in the source: ``2`` (Qt 5) or ``1, 2`` / ``2`` (Qt 6 ``QTypeRevision``)."""
    if qt_major == 5 or value > 0xFFFF:
        return str(value)
    major, minor = value >> 8, value & 0xFF
    if major == 0xFF:
        return str(minor)
    return f"{major}, {minor}" if minor != 0xFF else str(major)


def _ref_text(ref: ClassRef) -> str:
    """``ref.describe()`` with the class name clipped."""
    return replace(ref, name=clip_name(ref.name)).describe() if len(ref.name) > MAX_NAME_CHARS else ref.describe()


def _binding_name(binding: Binding) -> str:
    """``binding.name`` with the class and member names clipped."""
    return f"{clip_name(binding.class_name)}::{clip_name(binding.member)}"


class _Lines:
    """The lines of one report, cut before they would exceed ``limit`` characters.

    Once a line does not fit, the collector is full: every later line is
    refused, so a caller that stops at the first refusal does no more work
    than the cap allows.
    """

    def __init__(self, limit: int) -> None:
        self.lines: List[str] = []
        self.left = limit
        self.full = False

    def add(self, *lines: str) -> bool:
        """Append ``lines`` while they fit; False once the collector is full."""
        for line in lines:
            if self.full:
                return False
            cost = len(line) + 1
            if cost > self.left:
                self.full = True
                return False
            self.lines.append(line)
            self.left -= cost
        return not self.full

    def extend(self, lines: Iterable[str]) -> bool:
        """Append the lines of ``lines`` (taken one at a time) while they fit; False once full."""
        for line in lines:
            if not self.add(line):
                return False
        return not self.full

    def force(self, line: str) -> None:
        """Append ``line`` even when the collector is full (it closes a code block)."""
        self.lines.append(line)
        self.left = max(0, self.left - len(line) - 1)

    def declaration(self, cls: QtClass, bindings: Iterable[Binding]) -> bool:
        """Append the declaration of ``cls``, cut to the room left; False when it was cut."""
        if self.full:
            return False
        text, cut = _declaration(cls, _accessors(bindings, cls), self.left)
        self.force(text)
        if cut:
            self.full = True
        return not cut

    def text(self, *note: str) -> str:
        """The lines, with ``note`` after them when the collector filled up."""
        return "\n".join(self.lines + list(note) if self.full else self.lines) + "\n"


def _enum_lines(enum: Enumerator, macro: str, declared: Optional[Set[str]] = None) -> List[str]:
    """The declaration and macro lines of ``enum``.

    ``declared`` holds the C++ enums the class already declared: Q_ENUM(E)
    and Q_FLAG(Es) of one enum ``E`` declare ``enum E`` once.
    """
    name, enum_name = clip_name(enum.name), clip_name(enum.enum_name)
    lines: List[str] = []
    if declared is None or enum.enum_name not in declared:
        if declared is not None:
            declared.add(enum.enum_name)
        keys = ", ".join(f"{clip_name(k.name)} = {k.value:#x}" if enum.is_flag else
                         f"{clip_name(k.name)} = {enum.signed_value(k)}" for k in enum.keys)
        base = " : quint64" if enum.is_64bit else ""
        kind = "enum class" if enum.is_scoped else "enum"
        lines.append(f"{kind} {enum_name}{base} {{ {keys} }};")
    if enum.is_flag and enum.name != enum.enum_name:
        lines.append(f"Q_DECLARE_FLAGS({name}, {enum_name})")
        lines.append(f"{macro.replace('ENUM', 'FLAG')}({name})")
    elif enum.is_flag:
        lines.append(f"{macro.replace('ENUM', 'FLAG')}({name})")
    else:
        lines.append(f"{macro}({name})")
    return lines


def _defaults(methods: Sequence[Method]) -> Dict[int, int]:
    """``{index of a method: number of trailing parameters with default values}`` (from its clones).

    Each method is visited at most twice (no copy of the rest of the table per
    method), so the work stays linear in the number of methods.
    """
    out: Dict[int, int] = {}
    count = len(methods)
    for position, method in enumerate(methods):
        if method.cloned:
            continue
        fewest = len(method.arguments)
        following = position + 1
        while following < count:
            clone = methods[following]
            if not clone.cloned or clone.name != method.name:
                break
            fewest = min(fewest, len(clone.arguments))
            following += 1
        if fewest < len(method.arguments):
            out[method.index] = len(method.arguments) - fewest
    return out


def _method_line(short: str, qt_major: int, method: Method, defaults: int, invokable: bool) -> str:
    """One member line; ``short`` is the (clipped) class name constructors take."""
    method = clipped_method(method)
    params = []
    for position, arg in enumerate(method.arguments):
        text = f"{arg.type.name} {arg.name}".rstrip()
        if position >= len(method.arguments) - defaults:
            text += " = {}"
        params.append(text)
    prefix = ""
    if method.revisioned:
        prefix += f"Q_REVISION({revision_text(method.revision, qt_major)}) "
    if invokable:
        prefix += "Q_INVOKABLE "
    if method.kind == "constructor":
        return f"{prefix}{short}({', '.join(params)});"
    tag = f"{method.tag} " if method.tag else ""
    const = " const" if method.is_const else ""
    return f"{prefix}{tag}{method.return_name or 'void'} {method.name}({', '.join(params)}){const};"


def _accessor(accessors: Mapping[Tuple[str, str], str], prop: Property, role: str, default: str) -> str:
    found = accessors.get((prop.name, role))
    return default if found is None else clip_name(found)


def _property_line(cls: QtClass, prop: Property, accessors: Mapping[Tuple[str, str], str]) -> str:
    name = clip_name(prop.name)  # clipped once: the name is printed up to five times
    parts = [f"Q_PROPERTY({clip_name(prop.type.name)} {name}"]
    capital = name[:1].upper() + name[1:]
    if prop.has(C.PROP_READABLE):
        parts.append(f"READ {_accessor(accessors, prop, 'READ', name)}")
    if prop.has(C.PROP_WRITABLE):
        default = f"set{capital}" if prop.has(C.PROP_STD_CPP_SET) else "<setter>"
        parts.append(f"WRITE {_accessor(accessors, prop, 'WRITE', default)}")
    if prop.has(C.PROP_RESETTABLE):
        parts.append(f"RESET {_accessor(accessors, prop, 'RESET', 'reset' + capital)}")
    if prop.notify is not None:
        signal = cls.moc.method(prop.notify)
        parts.append(f"NOTIFY {clip_name(signal.name) if signal is not None else prop.notify}")
    elif prop.notify_name:
        parts.append(f"NOTIFY {clip_name(prop.notify_name)}")
    if prop.revision:
        parts.append(f"REVISION({revision_text(prop.revision, cls.qt_major)})")
    qt5 = cls.qt_major == 5
    for flag, resolve, word in ((C.PROP_DESIGNABLE, C.PROP_RESOLVE_DESIGNABLE, "DESIGNABLE"),
                                (C.PROP_SCRIPTABLE, C.PROP_RESOLVE_SCRIPTABLE, "SCRIPTABLE"),
                                (C.PROP_STORED, C.PROP_RESOLVE_STORED, "STORED")):
        if not prop.has(flag) and not (qt5 and prop.has(resolve)):
            parts.append(f"{word} false")
    if prop.has(C.PROP_USER):
        parts.append("USER true")
    for flag, word in ((C.PROP_CONSTANT, "CONSTANT"), (C.PROP_FINAL, "FINAL"), (C.PROP_REQUIRED, "REQUIRED")):
        if prop.has(flag):
            parts.append(word)
    if not qt5 and prop.has(C.PROP_BINDABLE):
        parts.append(f"BINDABLE bindable{capital}")
    return " ".join(parts) + ")"


ClassKey = Union[int, str]


def _class_key(binding: Binding) -> ClassKey:
    """The class of ``binding``: its meta object when known (two classes may share a name), else its name."""
    return binding.class_address if binding.class_address is not None else binding.class_name


def _belongs(binding: Binding, cls: QtClass) -> bool:
    """``binding`` is about ``cls`` (by meta object when the binding knows it, else by name)."""
    if binding.class_address is not None:
        return binding.class_address == cls.address
    return binding.class_name == cls.name


class _ByClass:
    """The bindings by class (with ``properties``, only the property accessors), in their order.

    A binding that knows its class's meta object is filed under that address,
    any other under its class name; :meth:`get` returns both kinds for a class.
    """

    def __init__(self, bindings: Iterable[Binding], *, properties: bool) -> None:
        self._groups: Dict[ClassKey, List[Tuple[int, Binding]]] = {}
        for position, binding in enumerate(bindings):
            if not properties or binding.prop is not None:
                self._groups.setdefault(_class_key(binding), []).append((position, binding))

    def get(self, cls: QtClass) -> List[Binding]:
        """The bindings of ``cls``, in their order."""
        found = self._groups.get(cls.address, []) + self._groups.get(cls.name, [])
        if len(found) > 1:
            found.sort(key=lambda item: item[0])
        return [binding for _position, binding in found]


def _by_class(bindings: Iterable[Binding], *, properties: bool) -> _ByClass:
    return _ByClass(bindings, properties=properties)


def _accessors(bindings: Iterable[Binding], cls: QtClass) -> Dict[Tuple[str, str], str]:
    out: Dict[Tuple[str, str], str] = {}
    for binding in bindings:
        if binding.prop is not None and _belongs(binding, cls):
            out[(binding.prop.name, binding.role.split()[0])] = binding.member
    return out


def _section(method: Method) -> str:
    """The access section a constructor or invokable method is declared in (an invalid access reads as public)."""
    return method.access if method.access in ("protected", "private") else "public"


def _declaration_lines(cls: QtClass, accessors: Mapping[Tuple[str, str], str]) -> Iterator[str]:
    """The lines of the declaration of ``cls``, made one at a time (so a caller may stop early)."""
    moc = cls.moc
    scopes = clip_name(cls.name).split("::")
    namespace, short = scopes[:-1], scopes[-1]
    record = cls.record
    first = f"// moc revision {moc.revision} ({cls.qt_label}), staticMetaObject at {record.address:#x}"
    if cls.static_metacall:
        first += f", qt_static_metacall at {cls.static_metacall:#x}"
    yield first
    indent = ""
    if cls.kind == "namespace":
        namespace = scopes
    for name in namespace:
        yield f"{indent}namespace {name} {{"
    body = "    "
    if cls.kind == "namespace":
        yield f"{indent}Q_NAMESPACE"
        for info in moc.class_infos:
            yield f'{indent}Q_CLASSINFO("{info.name}", "{info.value}")'
        declared: Set[str] = set()
        for enum in moc.enumerators:
            for line in _enum_lines(enum, "Q_ENUM_NS", declared):
                yield f"{indent}{line}"
        for _name in namespace:
            yield "}"
        return
    base = clip_name(cls.superclass.name)
    inherit = f" : public {base}" if base else ""
    yield f"class {short}{inherit}"
    yield "{"
    yield body + ("Q_OBJECT" if cls.kind == "object" else "Q_GADGET")
    for info in moc.class_infos:
        yield f'{body}Q_CLASSINFO("{info.name}", "{info.value}")'
    for prop in moc.properties:
        yield body + _property_line(cls, prop, accessors)
    qt_major = cls.qt_major
    defaults = _defaults(moc.methods)
    ctor_defaults = _defaults(moc.constructors)
    # constructors first, then invokable methods, each under the access moc recorded for it
    members = [(m, ctor_defaults.get(m.index, 0)) for m in moc.constructors if not m.cloned] + \
        [(m, defaults.get(m.index, 0)) for m in moc.invokables if not m.cloned]
    public = bool(moc.enumerators)
    if public:
        yield "public:"
        declared = set()
        for enum in moc.enumerators:
            for line in _enum_lines(enum, "Q_ENUM", declared):
                yield body + line
    for access in ("public", "protected", "private"):
        group = [(method, count) for method, count in members if _section(method) == access]
        if not group:
            continue
        if not (access == "public" and public):
            yield f"{access}:"
        for method, count in group:
            yield body + _method_line(short, qt_major, method, count, True)
    signals = moc.signals
    if any(not m.cloned for m in signals):
        yield "Q_SIGNALS:"
        for method in signals:
            if not method.cloned:
                yield body + _method_line(short, qt_major, method, defaults.get(method.index, 0), False)
    slots = moc.slots
    for access in ("public", "protected", "private"):
        if any(m.access == access and not m.cloned for m in slots):
            yield f"{access} Q_SLOTS:"
            for method in slots:
                if method.access == access and not method.cloned:
                    yield body + _method_line(short, qt_major, method, defaults.get(method.index, 0), False)
    yield "};"
    for _name in namespace:
        yield "}"


def _declaration(cls: QtClass, accessors: Mapping[Tuple[str, str], str], limit: int) -> Tuple[str, bool]:
    """The declaration of ``cls`` cut before it would exceed ``limit`` characters, and whether it was cut."""
    lines: List[str] = []
    left = limit
    for line in _declaration_lines(cls, accessors):
        left -= len(line) + 1
        if left < 0:
            lines.append(TRUNCATED_LINE)
            return "\n".join(lines), True
        lines.append(line)
    return "\n".join(lines), False


def class_declaration(cls: QtClass, bindings: Iterable[Binding] = (), limit: Optional[int] = None) -> str:
    """A C++ declaration of ``cls`` as moc saw it (signals, slots, properties, enums, ...).

    The text ends with a ``// ... (truncated)`` line instead of exceeding
    ``limit`` characters (default :data:`MAX_REPORT_CHARS`).
    """
    return _declaration(cls, _accessors(bindings, cls), MAX_REPORT_CHARS if limit is None else limit)[0]


def declarations_text(md: QtMetadata, bindings: Iterable[Binding] = ()) -> str:
    """The declarations of every class, base classes before derived ones (at most :data:`MAX_REPORT_CHARS`)."""
    accessors = _by_class(bindings, properties=True)
    ordered: List[QtClass] = []
    seen = set()
    by_address = md.by_address
    for cls in md.classes:
        chain: List[QtClass] = []  # cls and its bases not written yet, derived first (no recursion: chains can be long)
        current: Optional[QtClass] = cls
        while current is not None and current.address not in seen:
            seen.add(current.address)
            chain.append(current)
            current = by_address.get(current.superclass.address) if current.superclass.kind == INTERNAL else None
        ordered.extend(reversed(chain))
    out = _Lines(MAX_REPORT_CHARS)
    out.add(_DECLARATIONS_HEADER)
    for position, cls in enumerate(ordered):
        if position and not out.add(""):
            break
        if not out.declaration(cls, accessors.get(cls)):
            break
    if not ordered:
        out.add("")
    return out.text("", f"// {REPORT_TRUNCATED}")


def class_comment(cls: QtClass) -> List[str]:
    """Comment lines for the ``staticMetaObject`` address."""
    moc = cls.moc
    kind = {"object": "Q_OBJECT", "gadget": "Q_GADGET", "namespace": "Q_NAMESPACE"}[cls.kind]
    line = f"{kind} {clip_name(cls.name)}"
    if cls.superclass.name:
        line += f" : {clip_name(cls.superclass.name)}"
    counts = (f"{len(moc.signals)} signals, {len(moc.slots)} slots, {len(moc.invokables)} invokables, "
              f"{len(moc.properties)} properties, {len(moc.enumerators)} enums")
    return [line, f"moc revision {moc.revision} ({cls.qt_label}); {counts}"]


def _hierarchy(md: QtMetadata) -> Iterator[str]:
    """The lines of the class tree, made one at a time."""
    roots: Dict[str, List[QtClass]] = {}
    by_address = md.by_address
    for cls in md.classes:
        # a base inside the binary that was not recovered (rejected, or cut by the class limit) is a root
        if cls.superclass.kind != INTERNAL or cls.superclass.address not in by_address:
            label = cls.superclass.name or ""
            roots.setdefault(label, []).append(cls)
    shown: Set[int] = set()

    def walk(cls: QtClass, depth: int) -> Iterator[str]:
        if depth > 64:
            yield "  " * depth + "- ... (deeper subclasses omitted)"
            return
        if cls.address in shown:  # a superclass cycle
            return
        shown.add(cls.address)
        yield "  " * depth + f"- {clip_name(cls.name)}" + ("" if cls.kind == "object" else f" ({cls.kind})")
        for child in md.children(cls):
            yield from walk(child, depth + 1)

    for root in sorted(roots, key=lambda name: (name == "", name)):
        if root:
            label = clip_name(root)
            yield (f"- {label} (external)" if any(c.superclass.kind == EXTERNAL for c in roots[root])
                   else f"- {label}")
            for cls in sorted(roots[root], key=lambda c: c.name):
                yield from walk(cls, 1)
        else:
            for cls in sorted(roots[root], key=lambda c: c.name):
                yield from walk(cls, 0)
    # classes whose superclass chain forms a cycle are reached from no root: list each once
    if len(shown) < len(by_address):
        cyclic = _cyclic(md.classes, by_address)
        for cls in sorted(md.classes, key=lambda c: (c.name, c.address)):
            if cls.address not in shown and cls.address in cyclic:
                yield from walk(cls, 0)


def _cyclic(classes: Iterable[QtClass], by_address: Mapping[int, QtClass]) -> Set[int]:
    """The addresses of the classes whose chain of recovered superclasses never ends (linear time)."""
    reaches: Dict[int, bool] = {}  # address -> its chain loops
    for cls in classes:
        path: List[int] = []
        on_path: Set[int] = set()
        current: Optional[QtClass] = cls
        loops = False
        while current is not None:
            if current.address in reaches:
                loops = reaches[current.address]
                break
            if current.address in on_path:
                loops = True
                break
            path.append(current.address)
            on_path.add(current.address)
            superclass = current.superclass
            current = by_address.get(superclass.address) if superclass.kind == INTERNAL else None
        for address in path:
            reaches[address] = loops
    return {address for address, loops in reaches.items() if loops}


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


#: Rejection reasons the report lists for an empty result (the export has every one the analysis kept).
MAX_REPORT_REASONS = 5
_SEARCH_COUNTS = ("candidate data arrays", "pointer slots", "records rejected")


def _search_text(md: QtMetadata) -> str:
    """The search counts of ``md`` in one line (empty when the analysis kept none)."""
    stats = dict(md.stats)
    return ", ".join(f"{stats[name]} {name}" for name in _SEARCH_COUNTS if name in stats)


def _reason_lines(md: QtMetadata) -> List[str]:
    return [f"{text} ({count})" for text, count in md.rejections[:MAX_REPORT_REASONS]]


def _summary_rows(md: QtMetadata) -> List[Tuple[str, str]]:
    kinds: Dict[str, int] = {}
    for cls in md.classes:
        kinds[cls.kind] = kinds.get(cls.kind, 0) + 1
    names = (("object", "Q_OBJECT"), ("gadget", "Q_GADGET"), ("namespace", "Q_NAMESPACE"))
    detail = ", ".join(f"{kinds[kind]} {label}" for kind, label in names if kind in kinds)
    revisions = ", ".join(f"{rev} ({C.revision_label(rev)})" for rev in md.revisions) or "-"
    layouts = ", ".join(layout.label for layout in md.layouts) or "-"
    signals = sum(len(c.moc.signals) for c in md.classes)
    slots = sum(len(c.moc.slots) for c in md.classes)
    invokables = sum(len(c.moc.invokables) for c in md.classes)
    props = sum(len(c.moc.properties) for c in md.classes)
    rows = [("Classes", f"{len(md.classes)}" + (f" ({detail})" if detail else "")),
            ("moc revision", revisions), ("Meta object layout", layouts),
            ("External base classes", ", ".join(clip_name(name) for name in md.external_bases) or "-"),
            ("Signals / slots / invokables / properties", f"{signals} / {slots} / {invokables} / {props}")]
    search = _search_text(md)
    if search:
        rows.append(("Search", search))
    return rows


def metadata_markdown(md: QtMetadata, title: str, *, applied: Sequence[Tuple[str, str]] = (),
                      bindings: Iterable[Binding] = (), edges: Sequence[ConnectEdge] = ()) -> str:
    """The Markdown report (at most :data:`MAX_REPORT_CHARS` characters, then :data:`REPORT_TRUNCATED`)."""
    found = list(bindings)
    accessors = _by_class(found, properties=True)
    named = _by_class(found, properties=False)
    out = _Lines(MAX_REPORT_CHARS)
    out.add(f"# {title}", "")
    if not md.classes:
        out.add("No Qt meta objects were found: the binary has no moc-generated metadata that the search "
                "could validate (it may not use Qt's meta-object system, or keep its data in an unusual "
                "layout; try *Parse Meta Object Here* on a known staticMetaObject).")
        search = _search_text(md)
        if search:
            out.add("", f"Search: {_cell(search)}.")
        reasons = _reason_lines(md)
        if reasons:
            out.add("", "Most common reasons a candidate was rejected:", "")
            out.extend(f"- {_cell(line)}" for line in reasons)
        out.extend(_warnings_md(md))
        return out.text("", REPORT_TRUNCATED)
    out.add("| | |", "|---|---|")
    out.extend(f"| {_cell(k)} | {_cell(v)} |" for k, v in _summary_rows(md))
    if applied:
        out.add("", "## Changes", "", "| Change | Count |", "|---|---|")
        out.extend(f"| {_cell(k)} | {_cell(v)} |" for k, v in applied)
    out.add("", "## Class hierarchy", "")
    out.extend(_hierarchy(md))
    if edges:
        out.add("", "## Connections", "")
        out.extend(f"- `{edge.site:#x}` {_cell(edge.describe())}" for edge in edges[:MAX_REPORT_EDGES])
        if len(edges) > MAX_REPORT_EDGES:
            out.add(f"{len(edges) - MAX_REPORT_EDGES} more connections are in the export.")
    out.add("", "## Classes", "")
    for cls in md.classes[:MAX_REPORT_CLASSES]:
        if out.full:
            break
        rows = [f"### {clip_name(cls.name)}", "", "| | |", "|---|---|",
                f"| staticMetaObject | `{cls.address:#x}` ({cls.layout.label}) |",
                f"| qt_meta_stringdata | `{cls.record.stringdata:#x}` ({len(cls.strings)} strings) |",
                f"| qt_meta_data | `{cls.record.data:#x}` ({cls.moc.length} ints, revision {cls.revision}) |"]
        if cls.static_metacall:
            rows.append(f"| qt_static_metacall | `{cls.static_metacall:#x}` |")
        rows.append(f"| Superclass | {_cell(_ref_text(cls.superclass))} |")
        if cls.related:
            rows.append(f"| Related meta objects | {_cell(', '.join(_ref_text(r) for r in cls.related))} |")
        functions = sorted(named.get(cls), key=lambda b: b.address)
        if functions:
            rows.append(f"| Named functions | {len(functions)} |")
        if not out.add(*rows, "", "```cpp"):
            break
        complete = out.declaration(cls, accessors.get(cls))
        out.force("```")  # the code block is closed even when the declaration was cut
        if not complete or not out.add(""):
            break
        if functions:
            out.add("| Function | Address | Evidence |", "|---|---|---|")
            out.extend(f"| `{_cell(_binding_name(b))}` | `{b.address:#x}` | {_cell(b.evidence)} |"
                       for b in functions)
            out.add("")
    if len(md.classes) > MAX_REPORT_CLASSES:
        out.add(f"{len(md.classes) - MAX_REPORT_CLASSES} more classes are in the export.")
    out.extend(_warnings_md(md))
    return out.text("", REPORT_TRUNCATED)


def _warnings_md(md: QtMetadata) -> Iterator[str]:
    if not md.warnings:
        return
    yield from ("", "## Warnings", "")
    for warning in md.warnings[:MAX_REPORT_WARNINGS]:
        yield f"- {_cell(warning)}"
    if len(md.warnings) > MAX_REPORT_WARNINGS:
        yield f"- {len(md.warnings) - MAX_REPORT_WARNINGS} more warnings are in the export."


def metadata_plaintext(md: QtMetadata, title: str, *, applied: Sequence[Tuple[str, str]] = (),
                       bindings: Iterable[Binding] = (), edges: Sequence[ConnectEdge] = ()) -> str:
    """The plain-text report (at most :data:`MAX_REPORT_CHARS` characters, then :data:`REPORT_TRUNCATED`)."""
    accessors = _by_class(bindings, properties=True)
    out = _Lines(MAX_REPORT_CHARS)
    out.add(title, "=" * len(title))
    if not md.classes:
        out.add("No Qt meta objects were found.")
        search = _search_text(md)
        if search:
            out.add(f"Search: {search}.")
        reasons = _reason_lines(md)
        if reasons:
            out.add("Most common reasons a candidate was rejected:")
            out.extend(f"  {line}" for line in reasons)
    else:
        out.extend(f"{k}: {v}" for k, v in _summary_rows(md))
    if applied:
        out.add("", "Changes:")
        out.extend(f"  {k}: {v}" for k, v in applied)
    if md.classes:
        out.add("", "Class hierarchy:")
        out.extend("  " + line for line in _hierarchy(md))
    if edges:
        out.add("", "Connections:")
        out.extend(f"  {edge.site:#x} {edge.describe()}" for edge in edges[:MAX_REPORT_EDGES])
        if len(edges) > MAX_REPORT_EDGES:
            out.add(f"  {len(edges) - MAX_REPORT_EDGES} more connections are in the export.")
    for cls in md.classes[:MAX_REPORT_CLASSES]:
        if not out.add("") or not out.declaration(cls, accessors.get(cls)):
            break
    if md.warnings:
        out.add("", "Warnings:")
        out.extend(f"  {w}" for w in md.warnings[:MAX_REPORT_WARNINGS])
        if len(md.warnings) > MAX_REPORT_WARNINGS:
            out.add(f"  {len(md.warnings) - MAX_REPORT_WARNINGS} more warnings are in the export.")
    return out.text("", REPORT_TRUNCATED)


def _type_json(type_info) -> Dict[str, object]:
    return {"name": clip_name(type_info.name), "builtin": type_info.builtin}


FunctionKey = Tuple[ClassKey, int, str]


def _function_of(functions: Mapping[FunctionKey, int], cls: QtClass, method: Method) -> Optional[int]:
    """The function bound to ``method`` of ``cls``: by its meta object, else (a binding without one) by name."""
    found = functions.get((cls.address, method.index, method.kind))
    return found if found is not None else functions.get((cls.name, method.index, method.kind))


def _method_json(method: Method, functions: Mapping[FunctionKey, int], cls: QtClass,
                 class_name: str) -> Dict[str, object]:
    """``method`` as JSON (names clipped; ``class_name`` is the clipped name of ``cls``)."""
    shown = clipped_method(method)
    return {
        "index": method.index, "kind": method.kind, "access": method.access, "name": shown.name,
        "signature": shown.signature, "declaration": shown.declaration(class_name),
        "return": shown.return_name if method.kind != "constructor" else None,
        "parameters": [{"type": arg.type.name, "name": arg.name} for arg in shown.arguments],
        "tag": shown.tag, "flags": list(C.flag_names(method.flags & ~0x0F, C.METHOD_FLAG_NAMES)),
        "revision": method.revision, "function": _function_of(functions, cls, method),
    }


def _notify_json(moc, prop: Property) -> Optional[str]:
    signal = moc.method(prop.notify) if prop.notify is not None else None
    if signal is not None:
        return clipped_method(signal).signature
    return clip_name(prop.notify_name) if prop.notify_name is not None else None


class _InfoTexts:
    """The class-info texts of one export: in full while :data:`MAX_EXPORT_INFO_CHARS` lasts, then clipped."""

    def __init__(self) -> None:
        self.left = MAX_EXPORT_INFO_CHARS

    def shown(self, text: str) -> Tuple[str, bool]:
        """``text`` as the export writes it, and whether it was clipped."""
        if len(text) <= MAX_NAME_CHARS:
            return text, False
        if len(text) <= self.left:
            self.left -= len(text)
            return text, False
        return clip_name(text), True

    def entry(self, info: ClassInfo) -> Dict[str, object]:
        """``info`` as JSON: its texts, their string-table indices and whether a text was clipped."""
        name, name_clipped = self.shown(info.name)
        value, value_clipped = self.shown(info.value)
        return {"name": name, "value": value, "name_index": info.name_index, "value_index": info.value_index,
                "clipped": name_clipped or value_clipped}


def metadata_export(md: QtMetadata, *, bindings: Iterable[Binding] = (), edges: Sequence[ConnectEdge] = (),
                    tool_version: str = "") -> Dict[str, object]:
    """Everything recovered, as JSON-serializable data (names clipped to :data:`MAX_NAME_CHARS`).

    Each string table is written once and in full, under ``string_tables``,
    however many classes share it; a class names its table by
    ``tables.string_table`` (its position in that list) and
    ``tables.stringdata`` (its address).  Class infos are written in full
    (see :data:`MAX_EXPORT_INFO_CHARS`) with the indices of their strings in
    the class's table, so a clipped one is still in the export in full.  A
    function is attached to the class whose meta object its binding names
    (classes may share a name).
    """
    found = list(bindings)
    functions: Dict[FunctionKey, int] = {}
    for binding in found:
        if binding.method is not None:
            functions.setdefault((_class_key(binding), binding.method.index, binding.method.kind), binding.address)
    positions: Dict[Tuple[int, str], int] = {}
    string_tables: List[Dict[str, object]] = []
    infos = _InfoTexts()
    classes = []
    for cls in md.classes:
        table = cls.strings
        position = positions.get((table.address, table.kind))
        if position is None:
            position = positions[(table.address, table.kind)] = len(string_tables)
            string_tables.append({"address": table.address, "kind": table.kind, "strings": list(table.strings)})
        moc = cls.moc
        name = clip_name(cls.name)
        flag_table = C.PROPERTY_FLAG_NAMES_QT5 if cls.qt_major == 5 else C.PROPERTY_FLAG_NAMES_QT6
        classes.append({
            "name": name, "kind": cls.kind, "address": cls.address, "layout": cls.layout.value,
            "revision": moc.revision, "qt": cls.qt_label, "found_by": cls.found_by,
            "superclass": {"name": clip_name(cls.superclass.name), "kind": cls.superclass.kind,
                           "address": cls.superclass.address, "via": cls.superclass.via},
            "related": [{"name": clip_name(r.name), "kind": r.kind, "address": r.address, "via": r.via}
                        for r in cls.related],
            "tables": {"stringdata": cls.record.stringdata, "string_table": position, "strings": len(cls.strings),
                       "data": cls.record.data, "data_ints": moc.length, "static_metacall": cls.static_metacall or None,
                       "meta_types": cls.record.metatypes or None},
            "flags": list(C.flag_names(moc.flags, C.METAOBJECT_FLAG_NAMES)),
            "class_infos": [infos.entry(info) for info in moc.class_infos],
            "methods": [_method_json(m, functions, cls, name) for m in moc.methods],
            "constructors": [_method_json(m, functions, cls, name) for m in moc.constructors],
            "properties": [{
                "index": p.index, "name": clip_name(p.name), "type": _type_json(p.type),
                "flags": list(C.flag_names(p.flags, flag_table)), "notify": _notify_json(moc, p),
                "revision": p.revision} for p in moc.properties],
            "enums": [{"name": clip_name(e.name), "enum_name": clip_name(e.enum_name),
                       "flags": list(C.flag_names(e.flags, C.ENUM_FLAG_NAMES)),
                       "keys": [{"name": clip_name(k.name), "value": e.signed_value(k)} for k in e.keys]}
                      for e in moc.enumerators],
        })
    return {
        "tool": "Qt Metadata Recovery", "version": tool_version, "pointer_size": md.ptrsize,
        "big_endian": md.big_endian, "classes": classes, "string_tables": string_tables,
        "functions": [{"address": b.address, "name": _binding_name(b), "role": b.role, "confidence": b.confidence,
                       "evidence": b.evidence} for b in sorted(found, key=lambda b: b.address)],
        "connections": [{"kind": e.kind, "site": e.site, "function": e.function, "signal": e.signal_text,
                         "slot": e.slot_text, "signal_candidates": [r.short_label for r in e.signals],
                         "signal_candidate_count": e.signal_total,
                         "slot_candidates": [r.short_label for r in e.slots], "slot_candidate_count": e.slot_total,
                         "location": e.location} for e in edges],
        "warnings": list(md.warnings),
        "search": _search_json(md),
    }


def _search_json(md: QtMetadata) -> Dict[str, object]:
    """The search counts (``stats`` names with underscores) and the most common rejection reasons."""
    out: Dict[str, object] = {name.replace(" ", "_"): value for name, value in md.stats}
    if "classes" in out:  # classes merged later (Parse Meta Object Here) are counted too
        out["classes"] = len(md.classes)
    out["rejection_reasons"] = [{"reason": text, "count": count} for text, count in md.rejections]
    return out


def metadata_summary(md: QtMetadata) -> Dict[str, object]:
    """A small summary for the view's metadata store (strings and integers only)."""
    return {
        "classes": len(md.classes),
        "revisions": [int(r) for r in md.revisions],
        "layouts": [layout.value for layout in md.layouts],
        "externals": [clip_name(name) for name in list(md.externals)[:200]],
        "meta_objects": [[cls.address, clip_name(cls.name)] for cls in md.classes[:MAX_SUMMARY_META_OBJECTS]],
    }
