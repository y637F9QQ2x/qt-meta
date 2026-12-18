from __future__ import annotations

import json
from dataclasses import replace

import pytest

from qt_meta.core import constants as C
from qt_meta.core.connect import ConnectEdge, MethodRef
from qt_meta.core.metacall import Binding
from qt_meta.core.model import EXTERNAL, MAX_NAME_CHARS, NONE, ClassRef, QtMetadata
from qt_meta.core.recover import AnalysisOptions, analyze_image
from qt_meta.core import report
from qt_meta.core.report import (COMMENT_PREFIX, REPORT_TRUNCATED, class_comment, class_declaration,
                                 declarations_text, merge_comment, metadata_export, metadata_markdown,
                                 metadata_plaintext, metadata_summary, revision_text, strip_comment)

from mocgen import FClass, FEnum, FMethod, FProperty, ImageBuilder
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
    data = metadata_export(md, bindings=bindings, edges=[ConnectEdge("string", 1, 2, "a", "b")], tool_version="1.0.4")
    text = json.dumps(data)
    assert json.loads(text)["version"] == "1.0.4" and len(data["classes"]) == 6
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


# --------------------------------------------------------------------------- class infos in the export


def _introspection_xml(interface: str, methods: int) -> str:
    """The introspection XML that qdbusxml2cpp embeds in a D-Bus adaptor (``Q_CLASSINFO("D-Bus Introspection")``)."""
    lines = [f'  <interface name="{interface}">']
    for i in range(methods):
        lines += [f'    <method name="request{i}">', f'      <arg direction="in" type="s" name="argument{i}"/>',
                  f'      <arg direction="out" type="a{{sv}}" name="result{i}"/>', "    </method>"]
    lines += ['    <signal name="changed">', '      <arg type="u" name="state"/>', "    </signal>", "  </interface>"]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("revision", [7, 8, 12, 13])
@pytest.mark.parametrize("methods", [40, 1000])
def test_dbus_introspection_class_info_survives_the_export(revision, methods):
    xml = _introspection_xml("org.example.Service", methods)
    assert len(xml) > 4 * MAX_NAME_CHARS  # several KiB, as real adaptors carry (about 100 KiB for 1,000 methods)
    infos = [("D-Bus Interface", "org.example.Service"), ("D-Bus Introspection", xml)]
    builder = ImageBuilder()
    builder.add_class(FClass("Plain", slots=[FMethod("s")], infos=[("Author", "a")]), revision)
    builder.add_class(FClass("ServiceAdaptor", slots=[FMethod(f"request{i}") for i in range(3)], infos=infos), revision)
    md = analyze_image(builder.image())
    data = json.loads(json.dumps(metadata_export(md), ensure_ascii=False))  # as Export Metadata... writes it
    [adaptor] = [c for c in data["classes"] if c["name"] == "ServiceAdaptor"]
    assert [(i["name"], i["value"], i["clipped"]) for i in adaptor["class_infos"]] == \
        [(key, value, False) for key, value in infos]  # not clipped to 1 KiB (and then nowhere in full)
    table = data["string_tables"][adaptor["tables"]["string_table"]]
    assert table["address"] == adaptor["tables"]["stringdata"] and len(table["strings"]) == adaptor["tables"]["strings"]
    for info in adaptor["class_infos"]:
        assert table["strings"][info["name_index"]] == info["name"]
        assert table["strings"][info["value_index"]] == info["value"]
    assert len(data["string_tables"]) == 2 and {c["tables"]["string_table"] for c in data["classes"]} == {0, 1}
    [cls] = [c for c in md.classes if c.name == "ServiceAdaptor"]
    assert f'Q_CLASSINFO("D-Bus Introspection", "{xml}")' in class_declaration(cls)  # as the declarations show it


def test_class_infos_past_the_export_cap_stay_in_full_in_the_string_tables(monkeypatch):
    xml = _introspection_xml("org.example.Service", 40)
    builder = ImageBuilder()
    for name in ("A", "B", "C"):
        builder.add_class(FClass(name, infos=[("D-Bus Introspection", xml)]), 12)
    md = analyze_image(builder.image())
    monkeypatch.setattr(report, "MAX_EXPORT_INFO_CHARS", 2 * len(xml) + MAX_NAME_CHARS)
    data = metadata_export(md)
    infos = [c["class_infos"][0] for c in data["classes"]]
    assert [info["clipped"] for info in infos] == [False, False, True]
    assert [info["value"] for info in infos] == [xml, xml, xml[:MAX_NAME_CHARS] + "..."]
    for cls, info in zip(data["classes"], infos):
        assert data["string_tables"][cls["tables"]["string_table"]]["strings"][info["value_index"]] == xml
    monkeypatch.setattr(report, "MAX_EXPORT_INFO_CHARS", 0)
    assert all(c["class_infos"][0]["name"] == "D-Bus Introspection" for c in metadata_export(md)["classes"])


# --------------------------------------------------------------------------- comments the plugin writes

#: Every character ``str.splitlines`` ends a line at.
LINE_BREAKS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"


def test_plugin_lines_with_line_breaks_stay_one_line_each():
    # names from the binary are not validated: a method name may hold any line break
    line = "value\nChanged\r(int)\x85 v\u2028x\u2029y\x0b\x0c\x1c\x1d\x1e end\r\n"
    first = merge_comment("user note", [line, "second"])
    lines = first.split("\n")
    assert lines[0] == "user note" and len(lines) == 3 and all(l.startswith(COMMENT_PREFIX) for l in lines[1:])
    assert len(first.splitlines()) == 3 and not any(ch in LINE_BREAKS for l in lines for ch in l)
    text = first
    for _run in range(3):  # Recover All run three times: the comment does not grow
        text = merge_comment(text, [line, "second"])
        assert text == first
    assert strip_comment(text) == "user note"  # Remove [qt-meta] Comments leaves only the user's text
    assert strip_comment(merge_comment(None, [line])) == "" and strip_comment(merge_comment("", [line])) == ""
    assert merge_comment(None, ["\n", ""]) == f"{COMMENT_PREFIX} \n{COMMENT_PREFIX} "


@pytest.mark.parametrize("user", ["line1\r\nline2", "trailing\n", "\nleading", "a\u2028b", "a\x1eb", "x\x85y",
                                  "  spaced  \n\n", "see [qt-meta] docs\n", "line1\r\n[not a plugin line]", "\r",
                                  "tab\there\x0b\x0c"])
def test_user_comment_text_survives_merge_and_strip(user):
    assert strip_comment(user) == user  # no plugin line: nothing changes
    assert not report.has_plugin_lines(user)
    merged = merge_comment(user, ["one", "two"])
    assert report.has_plugin_lines(merged)
    assert strip_comment(merged) == user
    assert merge_comment(merged, ["one", "two"]) == merged
    assert merge_comment(merged, []) == user


# --------------------------------------------------------------------------- classes of one name


def _two_workers():
    """Two meta objects of one name (two ``Worker`` classes in different namespaces of a stripped binary)."""
    builder = ImageBuilder()
    placed = [builder.add_class(FClass("Worker", signals=[FMethod("done")], properties=[FProperty("value", "int")]),
                                12) for _ in range(2)]
    md = analyze_image(builder.image())
    first, second = (md.by_address[p.record] for p in placed)
    bindings = []
    for cls, base, accessor in ((first, 0x5000, "firstValue"), (second, 0x6000, "secondValue")):
        bindings.append(Binding(base, cls.name, "signal", "done", "high", "activate", cls.moc.methods[0],
                                class_address=cls.address))
        bindings.append(Binding(base + 0x100, cls.name, "READ accessor", accessor, "medium", "case 0", None,
                                cls.moc.properties[0], class_address=cls.address))
    return md, first, second, bindings


def test_classes_of_one_name_keep_their_own_functions():
    md, first, second, bindings = _two_workers()
    assert len(md.classes) == 2 and first.name == second.name == "Worker"
    exported = {c["address"]: c for c in metadata_export(md, bindings=bindings)["classes"]}
    assert exported[first.address]["methods"][0]["function"] == 0x5000
    assert exported[second.address]["methods"][0]["function"] == 0x6000
    markdown = metadata_markdown(md, "R", bindings=bindings)
    sections = {}
    for section in markdown.split("\n### ")[1:]:
        address = next(cls.address for cls in (first, second) if f"`{cls.address:#x}`" in section)
        sections[address] = section
    assert set(sections) == {first.address, second.address}
    for cls, own, other in ((first, (0x5000, 0x5100), (0x6000, 0x6100)), (second, (0x6000, 0x6100), (0x5000, 0x5100))):
        section = sections[cls.address]
        assert "| Named functions | 2 |" in section
        assert all(f"`{addr:#x}`" in section for addr in own) and not any(f"`{addr:#x}`" in section for addr in other)
    assert "READ firstValue" in class_declaration(first, bindings)
    assert "secondValue" not in class_declaration(first, bindings)
    assert "READ secondValue" in class_declaration(second, bindings)
    assert "firstValue" not in class_declaration(second, bindings)
    for text in (declarations_text(md, bindings), metadata_plaintext(md, "R", bindings=bindings), markdown):
        assert text.count("READ firstValue") == 1 and text.count("READ secondValue") == 1


def test_bindings_without_a_meta_object_still_match_by_name():
    md, first, second, _bindings = _two_workers()
    legacy = [Binding(0x7000, "Worker", "signal", "done", "high", "activate", first.moc.methods[0])]
    exported = metadata_export(md, bindings=legacy)["classes"]
    assert [c["methods"][0]["function"] for c in exported] == [0x7000, 0x7000]
    assert metadata_markdown(md, "R", bindings=legacy).count("| Named functions | 1 |") == 2


# --------------------------------------------------------------------------- summary and declarations


def test_related_externals_are_not_listed_as_base_classes():
    builder = ImageBuilder()
    builder.add_class(FClass("Holder", slots=[FMethod("s")]), 12)
    parsed = analyze_image(builder.image())
    cls = replace(parsed.classes[0], superclass=ClassRef(NONE),
                  related=(ClassRef(EXTERNAL, "Qt", 0x1234, "import slot"),))
    md = QtMetadata((cls,), parsed.ptrsize, parsed.big_endian)
    assert md.externals == ("Qt",) and md.external_bases == ()
    assert "| External base classes | - |" in metadata_markdown(md, "R")
    assert "External base classes: -" in metadata_plaintext(md, "R")
    assert metadata_summary(md)["externals"] == ["Qt"]  # the stored summary still names every external class
    based = QtMetadata((replace(cls, superclass=ClassRef(EXTERNAL, "QObject", 0x10, "import slot")),), 8, False)
    assert "| External base classes | QObject |" in metadata_markdown(based, "R")


def _section_of(lines, member):
    """The access label that the line declaring ``member`` is written under."""
    index = next(i for i, line in enumerate(lines) if line.strip().startswith(member))
    return next(line for line in reversed(lines[:index]) if line.endswith(":") and not line.startswith(" "))


def test_invokables_are_declared_under_their_access():
    builder = ImageBuilder()
    builder.add_class(FClass("Holder", slots=[FMethod("pub")],
                             methods=[FMethod("helper", access="private"), FMethod("prot", access="protected"),
                                      FMethod("open")],
                             constructors=[FMethod("", "", [("int", "i")], access="protected"),
                                           FMethod("", "", [])]), 12)
    cls = analyze_image(builder.image()).classes[0]
    assert [m.access for m in cls.moc.invokables] == ["private", "protected", "public"]
    lines = class_declaration(cls).splitlines()
    assert _section_of(lines, "Q_INVOKABLE void open();") == "public:"
    assert _section_of(lines, "Q_INVOKABLE Holder();") == "public:"
    assert _section_of(lines, "Q_INVOKABLE void prot();") == "protected:"
    assert _section_of(lines, "Q_INVOKABLE Holder(int i);") == "protected:"
    assert _section_of(lines, "Q_INVOKABLE void helper();") == "private:"
    assert _section_of(lines, "void pub();") == "public Q_SLOTS:"
    assert lines.count("public:") == lines.count("protected:") == lines.count("private:") == 1


def test_enums_and_public_invokables_share_one_public_section():
    builder = ImageBuilder()
    builder.add_class(FClass("Holder", methods=[FMethod("open"), FMethod("hidden", access="private")],
                             enums=[FEnum("Mode", [("A", 0)])]), 12)
    lines = class_declaration(analyze_image(builder.image()).classes[0]).splitlines()
    assert lines.count("public:") == 1 and _section_of(lines, "Q_INVOKABLE void open();") == "public:"
    assert _section_of(lines, "Q_ENUM(Mode)") == "public:"
    assert _section_of(lines, "Q_INVOKABLE void hidden();") == "private:"
