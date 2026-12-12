"""Reports, C++ declarations, comments and the JSON export of the recovered metadata."""

from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import constants as C
from .connect import ConnectEdge
from .metacall import Binding
from .model import EXTERNAL, INTERNAL, QtClass, QtMetadata
from .moc import Enumerator, Method, Property

__all__ = ["COMMENT_PREFIX", "class_comment", "class_declaration", "declarations_text", "merge_comment",
           "metadata_export", "metadata_markdown", "metadata_plaintext", "metadata_summary", "revision_text",
           "strip_comment"]

COMMENT_PREFIX = "[qt-meta]"
#: Hard cap on the classes the Markdown report details (the export has all of them).
MAX_REPORT_CLASSES = 400


def strip_comment(text: Optional[str]) -> str:
    """``text`` without its ``[qt-meta]`` lines."""
    lines = [line for line in (text or "").splitlines() if not line.startswith(COMMENT_PREFIX)]
    return "\n".join(lines).strip("\n")


def merge_comment(existing: Optional[str], lines: Sequence[str]) -> str:
    """Replace the ``[qt-meta]`` lines of ``existing`` with ``lines``; keep the rest."""
    kept = strip_comment(existing)
    new = "\n".join(f"{COMMENT_PREFIX} {line}" for line in lines)
    return f"{kept}\n{new}" if kept and new else (kept or new)


def revision_text(value: int, qt_major: int) -> str:
    """A revision as written in the source: ``2`` (Qt 5) or ``1, 2`` / ``2`` (Qt 6 ``QTypeRevision``)."""
    if qt_major == 5 or value > 0xFFFF:
        return str(value)
    major, minor = value >> 8, value & 0xFF
    if major == 0xFF:
        return str(minor)
    return f"{major}, {minor}" if minor != 0xFF else str(major)


def _enum_lines(enum: Enumerator, macro: str) -> List[str]:
    keys = ", ".join(f"{k.name} = {k.value:#x}" if enum.is_flag else f"{k.name} = {enum.signed_value(k)}"
                     for k in enum.keys)
    base = " : quint64" if enum.is_64bit else ""
    kind = "enum class" if enum.is_scoped else "enum"
    lines = [f"{kind} {enum.enum_name}{base} {{ {keys} }};"]
    if enum.is_flag and enum.name != enum.enum_name:
        lines.append(f"Q_DECLARE_FLAGS({enum.name}, {enum.enum_name})")
        lines.append(f"{macro.replace('ENUM', 'FLAG')}({enum.name})")
    elif enum.is_flag:
        lines.append(f"{macro.replace('ENUM', 'FLAG')}({enum.name})")
    else:
        lines.append(f"{macro}({enum.name})")
    return lines


def _defaults(methods: Sequence[Method]) -> Dict[int, int]:
    """``{index of a method: number of trailing parameters with default values}`` (from its clones)."""
    out: Dict[int, int] = {}
    for position, method in enumerate(methods):
        if method.cloned:
            continue
        fewest = len(method.arguments)
        for clone in methods[position + 1:]:
            if not clone.cloned or clone.name != method.name:
                break
            fewest = min(fewest, len(clone.arguments))
        if fewest < len(method.arguments):
            out[method.index] = len(method.arguments) - fewest
    return out


def _method_line(cls: QtClass, method: Method, defaults: int, invokable: bool) -> str:
    params = []
    for position, arg in enumerate(method.arguments):
        text = f"{arg.type.name} {arg.name}".rstrip()
        if position >= len(method.arguments) - defaults:
            text += " = {}"
        params.append(text)
    prefix = ""
    if method.revisioned:
        prefix += f"Q_REVISION({revision_text(method.revision, cls.qt_major)}) "
    if invokable:
        prefix += "Q_INVOKABLE "
    if method.kind == "constructor":
        return f"{prefix}{cls.short_name}({', '.join(params)});"
    tag = f"{method.tag} " if method.tag else ""
    const = " const" if method.is_const else ""
    return f"{prefix}{tag}{method.return_name or 'void'} {method.name}({', '.join(params)}){const};"


def _property_line(cls: QtClass, prop: Property, accessors: Mapping[Tuple[str, str], str]) -> str:
    parts = [f"Q_PROPERTY({prop.type.name} {prop.name}"]
    capital = prop.name[:1].upper() + prop.name[1:]
    if prop.has(C.PROP_READABLE):
        parts.append(f"READ {accessors.get((prop.name, 'READ'), prop.name)}")
    if prop.has(C.PROP_WRITABLE):
        default = f"set{capital}" if prop.has(C.PROP_STD_CPP_SET) else "<setter>"
        parts.append(f"WRITE {accessors.get((prop.name, 'WRITE'), default)}")
    if prop.has(C.PROP_RESETTABLE):
        parts.append(f"RESET {accessors.get((prop.name, 'RESET'), 'reset' + capital)}")
    if prop.notify is not None:
        signal = cls.moc.method(prop.notify)
        parts.append(f"NOTIFY {signal.name if signal is not None else prop.notify}")
    elif prop.notify_name:
        parts.append(f"NOTIFY {prop.notify_name}")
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


def _by_class(bindings: Iterable[Binding], *, properties: bool) -> Dict[str, List[Binding]]:
    """The bindings by class name (with ``properties``, only the property accessors), in their order."""
    out: Dict[str, List[Binding]] = {}
    for binding in bindings:
        if not properties or binding.prop is not None:
            out.setdefault(binding.class_name, []).append(binding)
    return out


def _accessors(bindings: Iterable[Binding], cls: QtClass) -> Dict[Tuple[str, str], str]:
    out: Dict[Tuple[str, str], str] = {}
    for binding in bindings:
        if binding.class_name == cls.name and binding.prop is not None:
            out[(binding.prop.name, binding.role.split()[0])] = binding.member
    return out


def class_declaration(cls: QtClass, bindings: Iterable[Binding] = ()) -> str:
    """A C++ declaration of ``cls`` as moc saw it (signals, slots, properties, enums, ...)."""
    moc = cls.moc
    accessors = _accessors(bindings, cls)
    scopes = cls.name.split("::")
    namespace, short = scopes[:-1], scopes[-1]
    record = cls.record
    out = [f"// moc revision {moc.revision} ({cls.qt_label}), staticMetaObject at {record.address:#x}"]
    if cls.static_metacall:
        out[0] += f", qt_static_metacall at {cls.static_metacall:#x}"
    indent = ""
    if cls.kind == "namespace":
        namespace = scopes
    for name in namespace:
        out.append(f"{indent}namespace {name} {{")
    body = "    "
    if cls.kind == "namespace":
        out.append(f"{indent}Q_NAMESPACE")
        for info in moc.class_infos:
            out.append(f'{indent}Q_CLASSINFO("{info.name}", "{info.value}")')
        for enum in moc.enumerators:
            out.extend(f"{indent}{line}" for line in _enum_lines(enum, "Q_ENUM_NS"))
        out.extend("}" for _name in namespace)
        return "\n".join(out)
    base = cls.superclass.name
    inherit = f" : public {base}" if base else ""
    out.append(f"class {short}{inherit}")
    out.append("{")
    out.append(body + ("Q_OBJECT" if cls.kind == "object" else "Q_GADGET"))
    for info in moc.class_infos:
        out.append(f'{body}Q_CLASSINFO("{info.name}", "{info.value}")')
    for prop in moc.properties:
        out.append(body + _property_line(cls, prop, accessors))
    sections: List[Tuple[str, List[str]]] = []
    public: List[str] = []
    for enum in moc.enumerators:
        public.extend(_enum_lines(enum, "Q_ENUM"))
    defaults = _defaults(list(moc.methods))
    ctor_defaults = _defaults(list(moc.constructors))
    for method in moc.constructors:
        if not method.cloned:
            public.append(_method_line(cls, method, ctor_defaults.get(method.index, 0), True))
    for method in moc.invokables:
        if not method.cloned:
            public.append(_method_line(cls, method, defaults.get(method.index, 0), True))
    if public:
        sections.append(("public:", public))
    signals = [_method_line(cls, m, defaults.get(m.index, 0), False) for m in moc.signals if not m.cloned]
    if signals:
        sections.append(("Q_SIGNALS:", signals))
    for access in ("public", "protected", "private"):
        slots = [_method_line(cls, m, defaults.get(m.index, 0), False) for m in moc.slots
                 if m.access == access and not m.cloned]
        if slots:
            sections.append((f"{access} Q_SLOTS:", slots))
    for label, lines in sections:
        out.append(label)
        out.extend(body + line for line in lines)
    out.append("};")
    out.extend("}" for _name in namespace)
    return "\n".join(out)


def declarations_text(md: QtMetadata, bindings: Iterable[Binding] = ()) -> str:
    """The declarations of every class, base classes before derived ones."""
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
    header = ("// Qt classes recovered from moc metadata. Accessor names in Q_PROPERTY follow the Qt\n"
              "// naming convention unless the code revealed them; '= {}' marks a parameter with a\n"
              "// default value (the value itself is not in the metadata).\n")
    return header + "\n\n".join(class_declaration(cls, accessors.get(cls.name, ())) for cls in ordered) + "\n"


def class_comment(cls: QtClass) -> List[str]:
    """Comment lines for the ``staticMetaObject`` address."""
    moc = cls.moc
    kind = {"object": "Q_OBJECT", "gadget": "Q_GADGET", "namespace": "Q_NAMESPACE"}[cls.kind]
    line = f"{kind} {cls.name}"
    if cls.superclass.name:
        line += f" : {cls.superclass.name}"
    counts = (f"{len(moc.signals)} signals, {len(moc.slots)} slots, {len(moc.invokables)} invokables, "
              f"{len(moc.properties)} properties, {len(moc.enumerators)} enums")
    return [line, f"moc revision {moc.revision} ({cls.qt_label}); {counts}"]


def _hierarchy(md: QtMetadata) -> List[str]:
    lines: List[str] = []
    roots: Dict[str, List[QtClass]] = {}
    for cls in md.classes:
        if cls.superclass.kind != INTERNAL:
            label = cls.superclass.name or ""
            roots.setdefault(label, []).append(cls)

    def walk(cls: QtClass, depth: int) -> None:
        if depth > 64:
            lines.append("  " * depth + "- ... (deeper subclasses omitted)")
            return
        lines.append("  " * depth + f"- {cls.name}" + ("" if cls.kind == "object" else f" ({cls.kind})"))
        for child in md.children(cls):
            walk(child, depth + 1)

    for root in sorted(roots, key=lambda name: (name == "", name)):
        if root:
            lines.append(f"- {root} (external)" if any(c.superclass.kind == EXTERNAL for c in roots[root])
                         else f"- {root}")
            for cls in sorted(roots[root], key=lambda c: c.name):
                walk(cls, 1)
        else:
            for cls in sorted(roots[root], key=lambda c: c.name):
                walk(cls, 0)
    return lines


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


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
    return [("Classes", f"{len(md.classes)}" + (f" ({detail})" if detail else "")),
            ("moc revision", revisions), ("Meta object layout", layouts),
            ("External base classes", ", ".join(md.externals) or "-"),
            ("Signals / slots / invokables / properties", f"{signals} / {slots} / {invokables} / {props}")]


def metadata_markdown(md: QtMetadata, title: str, *, applied: Sequence[Tuple[str, str]] = (),
                      bindings: Iterable[Binding] = (), edges: Sequence[ConnectEdge] = ()) -> str:
    found = list(bindings)
    accessors = _by_class(found, properties=True)
    named = _by_class(found, properties=False)
    out = [f"# {title}", ""]
    if not md.classes:
        out.append("No Qt meta objects were found: the binary has no moc-generated metadata that the search "
                   "could validate (it may not use Qt's meta-object system, or keep its data in an unusual "
                   "layout; try *Parse Meta Object Here* on a known staticMetaObject).")
        out.extend(_warnings_md(md))
        return "\n".join(out) + "\n"
    out += ["| | |", "|---|---|"]
    out += [f"| {_cell(k)} | {_cell(v)} |" for k, v in _summary_rows(md)]
    if applied:
        out += ["", "## Changes", "", "| Change | Count |", "|---|---|"]
        out += [f"| {_cell(k)} | {_cell(v)} |" for k, v in applied]
    out += ["", "## Class hierarchy", ""] + _hierarchy(md)
    if edges:
        out += ["", "## Connections", ""]
        out += [f"- `{edge.site:#x}` {_cell(edge.describe())}" for edge in edges[:500]]
    out += ["", "## Classes", ""]
    for cls in md.classes[:MAX_REPORT_CLASSES]:
        out += [f"### {cls.name}", "", "| | |", "|---|---|",
                f"| staticMetaObject | `{cls.address:#x}` ({cls.layout.label}) |",
                f"| qt_meta_stringdata | `{cls.record.stringdata:#x}` ({len(cls.strings)} strings) |",
                f"| qt_meta_data | `{cls.record.data:#x}` ({cls.moc.length} ints, revision {cls.revision}) |"]
        if cls.static_metacall:
            out.append(f"| qt_static_metacall | `{cls.static_metacall:#x}` |")
        out.append(f"| Superclass | {_cell(cls.superclass.describe())} |")
        if cls.related:
            out.append(f"| Related meta objects | {_cell(', '.join(r.describe() for r in cls.related))} |")
        functions = sorted(named.get(cls.name, ()), key=lambda b: b.address)
        if functions:
            out.append(f"| Named functions | {len(functions)} |")
        out += ["", "```cpp", class_declaration(cls, accessors.get(cls.name, ())), "```", ""]
        if functions:
            out += ["| Function | Address | Evidence |", "|---|---|---|"]
            out += [f"| `{_cell(b.name)}` | `{b.address:#x}` | {_cell(b.evidence)} |" for b in functions]
            out.append("")
    if len(md.classes) > MAX_REPORT_CLASSES:
        out.append(f"{len(md.classes) - MAX_REPORT_CLASSES} more classes are in the export.")
    out.extend(_warnings_md(md))
    return "\n".join(out) + "\n"


def _warnings_md(md: QtMetadata) -> List[str]:
    if not md.warnings:
        return []
    return ["", "## Warnings", ""] + [f"- {_cell(w)}" for w in md.warnings[:200]]


def metadata_plaintext(md: QtMetadata, title: str, *, applied: Sequence[Tuple[str, str]] = (),
                       bindings: Iterable[Binding] = (), edges: Sequence[ConnectEdge] = ()) -> str:
    accessors = _by_class(bindings, properties=True)
    out = [title, "=" * len(title)]
    if not md.classes:
        out.append("No Qt meta objects were found.")
    else:
        out += [f"{k}: {v}" for k, v in _summary_rows(md)]
    if applied:
        out += ["", "Changes:"] + [f"  {k}: {v}" for k, v in applied]
    if md.classes:
        out += ["", "Class hierarchy:"] + ["  " + line for line in _hierarchy(md)]
    if edges:
        out += ["", "Connections:"] + [f"  {edge.site:#x} {edge.describe()}" for edge in edges[:500]]
    for cls in md.classes[:MAX_REPORT_CLASSES]:
        out += ["", class_declaration(cls, accessors.get(cls.name, ()))]
    if md.warnings:
        out += ["", "Warnings:"] + [f"  {w}" for w in md.warnings[:200]]
    return "\n".join(out) + "\n"


def _type_json(type_info) -> Dict[str, object]:
    return {"name": type_info.name, "builtin": type_info.builtin}


def _method_json(method: Method, functions: Mapping[Tuple[str, int, str], int], cls: QtClass) -> Dict[str, object]:
    return {
        "index": method.index, "kind": method.kind, "access": method.access, "name": method.name,
        "signature": method.signature, "declaration": method.declaration(cls.name),
        "return": method.return_name if method.kind != "constructor" else None,
        "parameters": [{"type": arg.type.name, "name": arg.name} for arg in method.arguments],
        "tag": method.tag, "flags": list(C.flag_names(method.flags & ~0x0F, C.METHOD_FLAG_NAMES)),
        "revision": method.revision, "function": functions.get((cls.name, method.index, method.kind)),
    }


def metadata_export(md: QtMetadata, *, bindings: Iterable[Binding] = (), edges: Sequence[ConnectEdge] = (),
                    tool_version: str = "") -> Dict[str, object]:
    """Everything recovered, as JSON-serializable data."""
    found = list(bindings)
    functions: Dict[Tuple[str, int, str], int] = {}
    for binding in found:
        if binding.method is not None:
            functions.setdefault((binding.class_name, binding.method.index, binding.method.kind), binding.address)
    classes = []
    for cls in md.classes:
        moc = cls.moc
        flag_table = C.PROPERTY_FLAG_NAMES_QT5 if cls.qt_major == 5 else C.PROPERTY_FLAG_NAMES_QT6
        classes.append({
            "name": cls.name, "kind": cls.kind, "address": cls.address, "layout": cls.layout.value,
            "revision": moc.revision, "qt": cls.qt_label, "found_by": cls.found_by,
            "superclass": {"name": cls.superclass.name, "kind": cls.superclass.kind,
                           "address": cls.superclass.address, "via": cls.superclass.via},
            "related": [{"name": r.name, "kind": r.kind, "address": r.address, "via": r.via} for r in cls.related],
            "tables": {"stringdata": cls.record.stringdata, "strings": len(cls.strings), "data": cls.record.data,
                       "data_ints": moc.length, "static_metacall": cls.static_metacall or None,
                       "meta_types": cls.record.metatypes or None},
            "flags": list(C.flag_names(moc.flags, C.METAOBJECT_FLAG_NAMES)),
            "class_infos": [{"name": i.name, "value": i.value} for i in moc.class_infos],
            "methods": [_method_json(m, functions, cls) for m in moc.methods],
            "constructors": [_method_json(m, functions, cls) for m in moc.constructors],
            "properties": [{
                "index": p.index, "name": p.name, "type": _type_json(p.type),
                "flags": list(C.flag_names(p.flags, flag_table)),
                "notify": (moc.method(p.notify).signature if p.notify is not None and moc.method(p.notify)
                           else p.notify_name), "revision": p.revision} for p in moc.properties],
            "enums": [{"name": e.name, "enum_name": e.enum_name, "flags": list(C.flag_names(e.flags,
                                                                                         C.ENUM_FLAG_NAMES)),
                       "keys": [{"name": k.name, "value": e.signed_value(k)} for k in e.keys]}
                      for e in moc.enumerators],
            "strings": list(cls.strings.strings),
        })
    return {
        "tool": "Qt Metadata Recovery", "version": tool_version, "pointer_size": md.ptrsize,
        "big_endian": md.big_endian, "classes": classes,
        "functions": [{"address": b.address, "name": b.name, "role": b.role, "confidence": b.confidence,
                       "evidence": b.evidence} for b in sorted(found, key=lambda b: b.address)],
        "connections": [{"kind": e.kind, "site": e.site, "function": e.function, "signal": e.signal_text,
                         "slot": e.slot_text, "signal_candidates": [r.label for r in e.signals],
                         "slot_candidates": [r.label for r in e.slots], "location": e.location} for e in edges],
        "warnings": list(md.warnings),
    }


def metadata_summary(md: QtMetadata) -> Dict[str, object]:
    """A small summary for the view's metadata store (strings and integers only)."""
    return {
        "classes": len(md.classes),
        "revisions": [int(r) for r in md.revisions],
        "layouts": [layout.value for layout in md.layouts],
        "externals": list(md.externals)[:200],
        "meta_objects": [[cls.address, cls.name] for cls in md.classes[:5000]],
    }
