from __future__ import annotations

import json

from qt_meta.core import constants as C
from qt_meta.core.connect import ConnectEdge, MethodRef
from qt_meta.core.metacall import Binding
from qt_meta.core.model import QtMetadata
from qt_meta.core.recover import AnalysisOptions, analyze_image
from qt_meta.core import report
from qt_meta.core.report import (COMMENT_PREFIX, REPORT_TRUNCATED, class_comment, class_declaration,
                                 declarations_text, merge_comment, metadata_export, metadata_markdown,
                                 metadata_plaintext, metadata_summary, revision_text, strip_comment)

from mocgen import FClass, FMethod, FProperty, ImageBuilder
from qtfixtures import load


def fixture_md(name="qt693-pe-x86_64"):
    fx = load(name)
    return analyze_image(fx.image(), symbols=fx.symbols(), options=AnalysisOptions(layouts=fx.layouts,
                                                                                  runtime_links=fx.windows),
                         arch=fx.arch)


def test_comments():
    assert merge_comment("", ["a", "b"]) == f"{COMMENT_PREFIX} a\n{COMMENT_PREFIX} b"
    assert merge_comment(f"user\n{COMMENT_PREFIX} old", ["new"]) == f"user\n{COMMENT_PREFIX} new"
    assert merge_comment("user", []) == "user" and merge_comment(None, []) == ""
    assert strip_comment(f"{COMMENT_PREFIX} x\nkeep") == "keep" and strip_comment(None) == ""


def test_revision_text():
    assert revision_text(2, 5) == "2" and revision_text(0xFF02, 6) == "2"
    assert revision_text(0x0102, 6) == "1, 2" and revision_text(0x01FF, 6) == "1"
    assert revision_text(0x10000, 6) == "65536"


def test_declarations_of_the_fixture():
    md = fixture_md()
    text = declarations_text(md)
    assert text.index("class Counter : public QObject") < text.index("class Worker : public Counter")
    assert text.index("class Point\n") < text.index("class Point3 : public Point")
    counter = class_declaration(md.find("Counter"))
    for line in ('    Q_CLASSINFO("Author", "qt-meta fixture")',
                 "    Q_PROPERTY(int value READ value WRITE setValue RESET resetValue NOTIFY valueChanged)",
                 "    Q_PROPERTY(double ratio READ ratio CONSTANT)",
                 "    Q_PROPERTY(int level READ level WRITE setLevel NOTIFY levelChanged REVISION(3))",
                 "    enum Mode { Off = 0, On = 1, Auto = 7 };", "    Q_ENUM(Mode)",
                 "    Q_DECLARE_FLAGS(Options, Option)", "    Q_FLAG(Options)",
                 "    enum class Wide : quint64 { Low = 0x1, High = 0x10000000000 };",
                 "    Q_INVOKABLE Counter(QObject* parent = {});", "    Q_INVOKABLE int add(int a, int b = {}) const;",
                 "    Q_REVISION(2) Q_INVOKABLE void revisioned(qlonglong big);", "Q_SIGNALS:",
                 "    void valueChanged(int newValue);", "public Q_SLOTS:", "    void setMode(Counter::Mode mode);"):
        assert line in counter.splitlines(), line
    worker = class_declaration(md.find("fx::Worker"))
    assert worker.splitlines()[1] == "namespace fx {" and "protected Q_SLOTS:" in worker and worker.endswith("}")
    namespace = class_declaration(md.find("fx"))
    assert "Q_NAMESPACE" in namespace and "enum class Channel { Red = 1, Green = 2, Blue = 4 };" in namespace
    assert "Q_ENUM_NS(Channel)" in namespace
    assert "Q_GADGET" in class_declaration(md.find("Point"))


def test_property_flags_and_accessors():
    builder = ImageBuilder()
    flags6 = C.PROP_READABLE | C.PROP_WRITABLE | C.PROP_USER | C.PROP_FINAL | C.PROP_REQUIRED | C.PROP_BINDABLE
    builder.add_class(FClass("P", signals=[FMethod("ch")], properties=[
        FProperty("hidden", "int", flags=flags6),
        FProperty("base", "int", notify_unresolved="objectNameChanged",
                  flags=C.PROP_READABLE | C.PROP_DESIGNABLE | C.PROP_SCRIPTABLE | C.PROP_STORED)],
        infos=[("K", "V")]), 12)
    builder.add_class(FClass("Q5", properties=[FProperty("r", "int", flags=C.PROP_READABLE | C.PROP_RESOLVE_STORED |
                                                         C.PROP_DESIGNABLE | C.PROP_SCRIPTABLE)]), 8)
    md = analyze_image(builder.image())
    cls = md.find("P")
    binding = Binding(0x10, "P", "WRITE accessor", "putHidden", "medium", "case 0", None, cls.moc.properties[0])
    text = class_declaration(cls, [binding])
    assert ("Q_PROPERTY(int hidden READ hidden WRITE putHidden DESIGNABLE false SCRIPTABLE false STORED false "
            "USER true FINAL REQUIRED BINDABLE bindableHidden)") in text
    assert "Q_PROPERTY(int base READ base NOTIFY objectNameChanged)" in text
    assert "Q_PROPERTY(int r READ r)" in class_declaration(md.find("Q5"))


def test_comment_lines():
    md = fixture_md()
    lines = class_comment(md.find("Counter"))
    assert lines[0] == "Q_OBJECT Counter : QObject"
    assert lines[1].startswith("moc revision 13 (Qt 6.9 or later); 5 signals, 6 slots, 5 invokables")
    assert class_comment(md.find("fx"))[0] == "Q_NAMESPACE fx"


def test_markdown_and_plaintext():
    md = fixture_md()
    counter = md.find("Counter")
    bindings = [Binding(counter.static_metacall, "Counter", "signal", "valueChanged", "high", "activate",
                        counter.moc.methods[0])]
    sig = MethodRef("Counter", 0, "signal", "valueChanged(int)")
    edges = [ConnectEdge("string", 1, 0x1234, "SIGNAL(valueChanged(int))", "SLOT(show(int))", (sig,), ())]
    text = metadata_markdown(md, "Report", applied=[("Symbols named", "3")], bindings=bindings, edges=edges)
    assert text.startswith("# Report") and "| Classes | 6 (4 Q_OBJECT, 2 Q_GADGET, 1 Q_NAMESPACE) |" not in text
    assert "| Classes | 6 (3 Q_OBJECT, 2 Q_GADGET, 1 Q_NAMESPACE) |" in text
    assert "## Changes" in text and "## Class hierarchy" in text and "- QObject (external)" in text
    assert "  - Counter" in text and "    - fx::Worker" in text and "## Connections" in text
    assert "`Counter::valueChanged`" in text and "```cpp" in text
    plain = metadata_plaintext(md, "Report", applied=[("Symbols named", "3")], bindings=bindings, edges=edges)
    assert plain.startswith("Report\n======") and "Connections:" in plain and "Class hierarchy:" in plain
    empty = QtMetadata((), 8, False, ("a warning",))
    assert "No Qt meta objects were found" in metadata_markdown(empty, "R") and "## Warnings" in \
        metadata_markdown(empty, "R")
    assert "No Qt meta objects were found." in metadata_plaintext(empty, "R") and "Warnings:" in \
        metadata_plaintext(empty, "R")


def test_report_cap(monkeypatch):
    monkeypatch.setattr(report, "MAX_REPORT_CLASSES", 2)
    text = metadata_markdown(fixture_md(), "R")
    assert "4 more classes are in the export." in text


def test_export_and_summary():
    md = fixture_md()
    counter = md.find("Counter")
    bindings = [Binding(0x1000, "Counter", "slot", "setValue", "medium", "case 5", counter.moc.methods[5])]
    data = metadata_export(md, bindings=bindings, edges=[ConnectEdge("string", 1, 2, "a", "b")], tool_version="1.0.2")
    text = json.dumps(data)
    assert json.loads(text)["version"] == "1.0.2" and len(data["classes"]) == 6
    exported = next(c for c in data["classes"] if c["name"] == "Counter")
    assert exported["superclass"] == {"name": "QObject", "kind": "external", "address": exported["superclass"]["address"],
                                      "via": "getter, import slot"}
    assert exported["methods"][5]["function"] == 0x1000 and exported["methods"][0]["function"] is None
    assert exported["methods"][11]["flags"] == ["Const"] and exported["enums"][2]["flags"] == ["Flag", "Scoped",
                                                                                              "64Bit"]
    assert exported["properties"][0]["notify"] == "valueChanged(int)"
    assert data["functions"][0]["name"] == "Counter::setValue" and data["connections"][0]["signal"] == "a"
    summary = metadata_summary(md)
    assert summary["classes"] == 6 and summary["revisions"] == [13] and summary["externals"] == ["QObject"]
    assert summary["layouts"] == ["qt6-indirect"] and [counter.address, "Counter"] in summary["meta_objects"]


def _before_the_cut(text: str) -> list:
    """The lines of a capped report before its cut (the truncation markers and the blank line before them)."""
    lines = text.split("\n")
    for marker in ("// ... (truncated)", REPORT_TRUNCATED, f"// {REPORT_TRUNCATED}"):
        if marker in lines:
            lines = lines[:lines.index(marker)]
    while lines and not lines[-1]:
        lines.pop()
    return lines


def test_reports_cut_at_any_size_are_prefixes_of_the_full_report(monkeypatch):
    md = fixture_md()
    md = QtMetadata(md.classes, md.ptrsize, md.big_endian, tuple(f"warning {n}" for n in range(40)))
    counter = md.find("Counter")
    bindings = [Binding(0x1000, "Counter", "slot", "setValue", "medium", "case 5", counter.moc.methods[5])]
    sig = MethodRef("Counter", 0, "signal", "valueChanged(int)")
    edges = [ConnectEdge("string", 1, 0x1000 + n, "SIGNAL(valueChanged(int))", "SLOT(show(int))", (sig,), ())
             for n in range(30)]
    renderers = (lambda: metadata_markdown(md, "R", bindings=bindings, edges=edges),
                 lambda: metadata_plaintext(md, "R", bindings=bindings, edges=edges),
                 lambda: declarations_text(md, bindings))
    full = [render() for render in renderers]
    assert not any(REPORT_TRUNCATED in text for text in full)
    cuts = set()
    for cap in list(range(0, 3000, 23)) + list(range(3000, max(len(t) for t in full) + 64, 211)):
        monkeypatch.setattr(report, "MAX_REPORT_CHARS", cap)
        for render, whole in zip(renderers, full):
            text = render()
            assert len(text) <= cap + 160
            if REPORT_TRUNCATED not in text:
                assert text == whole  # a report that fits is the report
                continue
            lines = _before_the_cut(text)
            assert whole.split("\n")[:len(lines)] == lines
            cuts.add((render, len(lines)))
    assert len(cuts) > 100  # cut at many different places
    # room for exactly the header and the first declaration: the cut falls before the blank line after it
    end = full[2].index("\n\n// moc revision")
    monkeypatch.setattr(report, "MAX_REPORT_CHARS", end + 1)
    assert declarations_text(md, bindings) == full[2][:end] + f"\n\n// {REPORT_TRUNCATED}\n"


def test_export_of_an_ambiguous_connection():
    md = fixture_md()
    refs = tuple(MethodRef(f"C{n}", 0, "signal", "ping()") for n in range(5))  # 5 of 5,000 candidates kept
    one = MethodRef("Display", 0, "slot", "show(int)")
    edges = [ConnectEdge("string", 1, 2, "SIGNAL(ping())", "SLOT(show(int))", refs, (one,), "", (), 5000, 1),
             ConnectEdge("string", 3, 4, "SIGNAL(a())", "SLOT(b())", refs[:2], ())]  # built without counts
    exported = metadata_export(md, edges=edges)["connections"]
    assert exported[0]["signal_candidates"] == [f"C{n}::ping()" for n in range(5)]
    assert (exported[0]["signal_candidate_count"], exported[0]["slot_candidate_count"]) == (5000, 1)
    assert exported[0]["slot_candidates"] == ["Display::show(int)"]
    assert (exported[1]["signal_candidate_count"], exported[1]["slot_candidate_count"]) == (2, 0)
    assert "SIGNAL(ping()) (ambiguous: 5000 classes) -> Display::show(int)" in metadata_markdown(md, "R", edges=edges)


def test_declarations_visit_each_binding_once(monkeypatch):
    builder = ImageBuilder()
    for number in range(300):
        builder.add_class(FClass(f"C{number}", slots=[FMethod("s")], properties=[FProperty("p", "int")]), 12)
    md = analyze_image(builder.image())
    assert len(md.classes) == 300
    bindings = []
    for cls in md.classes:
        prop, slot = cls.moc.properties[0], cls.moc.methods[0]
        bindings.append(Binding(0x100000 + len(bindings), cls.name, "READ accessor", f"get{cls.name}", "medium",
                                "case 0", None, prop))
        bindings.append(Binding(0x100000 + len(bindings), cls.name, "WRITE accessor", f"put{cls.name}", "medium",
                                "case 0", None, prop))
        for _ in range(8):
            bindings.append(Binding(0x100000 + len(bindings), cls.name, "slot", "s", "medium", "case 0", slot))
    assert len(bindings) == 3000
    expected = {cls.name: class_declaration(cls, bindings) for cls in md.classes}  # every binding, as before
    visits = []
    original = report._accessors

    def counting(items, cls):
        items = list(items)
        visits.append(len(items))
        return original(items, cls)

    monkeypatch.setattr(report, "_accessors", counting)
    text = declarations_text(md, bindings)
    assert sum(visits) <= len(bindings) + 8  # was classes x bindings
    assert all(expected[cls.name] in text for cls in md.classes)
    assert "Q_PROPERTY(int p READ getC7 WRITE putC7)" in expected["C7"]
    visits.clear()
    markdown = metadata_markdown(md, "R", bindings=bindings)
    plain = metadata_plaintext(md, "R", bindings=bindings)
    assert sum(visits) <= 2 * len(bindings) + 8
    assert all(expected[cls.name] in markdown and expected[cls.name] in plain for cls in md.classes)
    assert markdown.count("| Named functions | 10 |") == 300


def test_deep_hierarchies_say_where_they_are_cut():
    builder = ImageBuilder()
    placed = [builder.add_class(FClass(f"D{i}", slots=[FMethod("s")]), 12) for i in range(100)]
    for i in range(len(placed) - 1):  # D0 derives from D1, ...: a chain 100 classes deep
        builder.set_pointer(placed[i].record, placed[i + 1].record)
    md = analyze_image(builder.image())
    assert len(md.classes) == 100
    for text in (metadata_markdown(md, "chain"), metadata_plaintext(md, "chain")):
        assert text.count("(deeper subclasses omitted)") == 1
        assert "- D35" in text and "- D34\n" not in text


def test_qt5_declarations():
    md = fixture_md("qt5152-elf-x86_64")
    counter = class_declaration(md.find("Counter"))
    assert "Q_REVISION(2) Q_INVOKABLE void revisioned(qlonglong big);" in counter
    assert "Q_PROPERTY(int level READ level WRITE setLevel NOTIFY levelChanged REVISION(3))" in counter
    assert "int add(int a, int b = {});" in counter  # Qt 5 does not record const
