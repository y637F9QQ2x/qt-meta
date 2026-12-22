"""Limits and search counts reach the report, the export and the log, not only the log."""

from __future__ import annotations

import json
from types import SimpleNamespace

import binaryninja as bn
import pytest

from qt_meta import bn_adapter as adapter
from qt_meta import plugin
from qt_meta.core import recover
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.model import QtMetadata
from qt_meta.core.recover import AnalysisOptions, analyze_image, rejection_reason
from qt_meta.core.report import MAX_REPORT_REASONS, metadata_export, metadata_markdown, metadata_plaintext

from bnviews import Op, block, call, const, const_ptr, eq, if_, metacall_function, node, switch, var
from mocgen import FClass, FMethod, ImageBuilder
from qtfixtures import load
from test_plugin import qt_view


@pytest.fixture(autouse=True)
def _fresh_plugin_state():
    plugin._RUNNING.clear()
    plugin._REGISTERED = False
    plugin._register_settings()
    yield
    plugin._RUNNING.clear()


def fixture_md(name="qt693-pe-x86_64"):
    fx = load(name)
    return analyze_image(fx.image(), symbols=fx.symbols(), options=AnalysisOptions(layouts=fx.layouts,
                                                                                  runtime_links=fx.windows),
                         arch=fx.arch)


# --------------------------------------------------------------------------- core: search counts


def test_rejection_reasons_group_values_and_are_clipped():
    assert rejection_reason("data array has revision 99 (at 0x1000)") == "data array has revision N (at N)"
    assert rejection_reason("class name 'a b' is not a C++ name") == "class name N is not a C++ name"
    assert rejection_reason('type id 0x8000 is "odd"') == "type id N is N"
    long = rejection_reason("x" * 1000)
    assert len(long) == recover.MAX_REASON_CHARS and long.endswith("...")


def test_the_search_counts_its_rejection_reasons():
    md = fixture_md()
    stats = dict(md.stats)
    assert stats["classes"] == len(md.classes)
    assert sum(count for _text, count in md.rejections) <= stats["records rejected"]
    assert len(md.rejections) <= recover.MAX_REASONS_KEPT
    counts = [count for _text, count in md.rejections]
    assert counts == sorted(counts, reverse=True)


def test_rejection_reason_kinds_are_bounded():
    search = recover._Search(MemoryImage([Region(0x1000, b"\0" * 16)]), recover.SymbolTable(), AnalysisOptions(),
                             None, None)
    for n in range(recover.MAX_REASON_KINDS + 30):
        search.count_reason(f"check {chr(ord('a') + n % 26)}{chr(ord('a') + n // 26)} failed")
    assert len(search.reasons) <= recover.MAX_REASON_KINDS + 1
    assert recover.OTHER_REASON in search.reasons
    assert sum(search.reasons.values()) == recover.MAX_REASON_KINDS + 30
    top = search.top_reasons()
    assert len(top) == recover.MAX_REASONS_KEPT and top[0] == (recover.OTHER_REASON, 30)


def test_a_rejected_candidate_is_counted():
    builder = ImageBuilder()
    cls = builder.add_class(FClass("Broken", slots=[FMethod("run")]), 12)
    image = builder.image()
    image_bad = image
    for region in image.regions:  # point the record's string table into unmapped memory
        if region.start <= cls.record < region.end:
            data = bytearray(region.data)
            offset = cls.record - region.start + image.ptrsize  # stringdata follows superdata in the Qt 5 record
            data[offset:offset + image.ptrsize] = (0x7FFF0000).to_bytes(image.ptrsize, "little")
            regions = [Region(r.start, bytes(data), r.name, r.readable, r.writable, r.executable) if r is region
                       else r for r in image.regions]
            image_bad = MemoryImage(regions, ptrsize=image.ptrsize, big_endian=image.big_endian)
    md = analyze_image(image_bad, options=AnalysisOptions(follow_links=False))
    assert not md.classes and dict(md.stats)["records rejected"] >= 1
    assert md.rejections and md.rejections[0][1] >= 1


# --------------------------------------------------------------------------- core: report and export


def test_the_report_has_a_search_row():
    md = fixture_md()
    stats = dict(md.stats)
    text = metadata_markdown(md, "R")
    assert f"| Search | {stats['candidate data arrays']} candidate data arrays, {stats['pointer slots']} pointer " \
           f"slots, {stats['records rejected']} records rejected |" in text
    assert f"Search: {stats['candidate data arrays']} candidate data arrays" in metadata_plaintext(md, "R")
    # a metadata without stats (Parse Meta Object Here) has no such row
    assert "| Search |" not in metadata_markdown(QtMetadata(md.classes, md.ptrsize, md.big_endian), "R")


def test_an_empty_report_shows_the_search_and_the_rejection_reasons():
    reasons = tuple((f"reason {n}", 10 - n) for n in range(8))
    empty = QtMetadata((), 8, False, ("a warning",), (("candidate data arrays", 3), ("pointer slots", 4),
                                                      ("records rejected", 9), ("classes", 0)), reasons)
    text = metadata_markdown(empty, "R")
    assert "Search: 3 candidate data arrays, 4 pointer slots, 9 records rejected." in text
    assert "Most common reasons a candidate was rejected:" in text and "- reason 0 (10)" in text
    assert f"reason {MAX_REPORT_REASONS - 1}" in text and f"reason {MAX_REPORT_REASONS}" not in text
    assert text.index("Most common reasons") < text.index("## Warnings")
    plain = metadata_plaintext(empty, "R")
    assert "Search: 3 candidate data arrays, 4 pointer slots, 9 records rejected." in plain
    assert "  reason 0 (10)" in plain and f"reason {MAX_REPORT_REASONS}" not in plain
    bare = QtMetadata((), 8, False)
    assert "Search:" not in metadata_markdown(bare, "R") and "Most common" not in metadata_plaintext(bare, "R")


def test_the_export_has_a_search_object():
    md = fixture_md()
    data = metadata_export(md)
    assert data["search"]["candidate_data_arrays"] == dict(md.stats)["candidate data arrays"]
    assert data["search"]["classes"] == len(md.classes)
    assert data["search"]["rejection_reasons"] == [{"reason": t, "count": c} for t, c in md.rejections]
    assert {"tool", "version", "classes", "string_tables", "functions", "connections", "warnings"} <= set(data)
    json.dumps(data)
    assert metadata_export(QtMetadata((), 8, False))["search"] == {"rejection_reasons": []}


# --------------------------------------------------------------------------- adapter: notes


def test_a_segment_past_the_read_limit_is_noted():
    notes = []
    image = adapter.image_from_view(bn.BinaryView(b"x" * 64), max_bytes=8, notes=notes)
    assert image.regions == ()
    assert len(notes) == 1 and "was not searched" in notes[0] and "0x40 bytes" in notes[0]
    assert adapter.image_from_view(bn.BinaryView(b"x" * 64), max_bytes=8).regions == ()  # notes are optional


def test_view_inputs_carry_the_read_notes(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_IMAGE_BYTES", 8)
    monkeypatch.setattr(adapter.image_from_view, "__defaults__", (8,))
    inputs = adapter.view_inputs(bn.BinaryView(b"x" * 64))
    assert inputs.notes and "was not searched" in inputs.notes[0]
    assert adapter.view_inputs(bn.BinaryView(b"x" * 4)).notes == []


def test_a_dispatch_walk_cut_short_is_noted(monkeypatch):
    from bnviews import synthetic_view
    view, builder, counter, display, activate, _s, _t, code = synthetic_view()
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    func.hlil_root = block(if_(eq(var(c), const(0)), switch(var(ident), [([k], block(call(code[k % 8], var(o))))
                                                                         for k in range(40)])))
    internal = adapter.is_internal_function(view)
    notes = []
    adapter.dispatch_cases(func, internal, notes=notes)
    assert notes == []
    monkeypatch.setattr(adapter, "MAX_DISPATCH_NODES", 20)
    adapter.dispatch_cases(func, internal, notes=notes)
    assert len(notes) == 1 and notes[0].startswith(f"qt_static_metacall at {func.start:#x}: the walk stopped")


def test_a_string_argument_walk_cut_short_is_logged_and_noted(monkeypatch):
    strings = {0x5000, 0x5010}
    root = block(*[node(Op.HLIL_NOP) for _ in range(6)], call(0x9000, const_ptr(0x5000), const_ptr(0x5010)))
    func = SimpleNamespace(start=0x4000, hlil=SimpleNamespace(root=root))
    notes = []
    assert len(adapter._string_arguments(func, strings, 2, notes)) == 2 and notes == []
    monkeypatch.setattr(adapter, "MAX_HLIL_NODES", 3)
    bn.LOG.clear()
    assert adapter._string_arguments(func, strings, 2, notes) == []
    assert len(notes) == 1 and "at 0x4000" in notes[0] and "at least 2 string references" in notes[0]
    assert any(level == "warn" and t == notes[0] for level, t, _g in bn.LOG)
    nameless = SimpleNamespace(hlil=SimpleNamespace(root=root))
    assert adapter._string_arguments(nameless, strings, 2) == []  # logged only
    assert any("the function: the search" in t for _l, t, _g in bn.LOG)


def test_string_uses_passes_the_search_notes_on(monkeypatch):
    def fake_find(image, ranges, *, should_cancel=None, notes=None):
        notes.append("the string search stopped early")
        return []

    monkeypatch.setattr(adapter, "find_signal_slot_strings", fake_find)
    notes = []
    view = bn.BinaryView(b"\0" * 16)
    assert adapter.string_uses(view, adapter.image_from_view(view), notes=notes) == ([], [])
    assert notes == ["the string search stopped early"]
    assert adapter.string_uses(view, adapter.image_from_view(view)) == ([], [])  # notes are optional


# --------------------------------------------------------------------------- plugin


def test_missing_activate_is_reported(monkeypatch):
    monkeypatch.setattr(adapter, "is_activate_symbol", lambda name: False)
    view, _where = qt_view()
    task = plugin.recover_all(view)
    assert task.completed
    assert plugin.NO_ACTIVATE_NOTE in plugin.cached_analysis(view).notes
    assert plugin.NO_ACTIVATE_NOTE in bn.REPORTS[-1][2] and plugin.NO_ACTIVATE_NOTE in bn.REPORTS[-1][3]
    assert any(level == "warn" and t == plugin.NO_ACTIVATE_NOTE for level, t, _g in bn.LOG)


def test_found_activate_or_no_signals_add_no_note():
    view, _where = qt_view()
    assert plugin.recover_all(view).completed
    assert plugin.NO_ACTIVATE_NOTE not in plugin.cached_analysis(view).notes
    assert plugin.NO_ACTIVATE_NOTE not in bn.REPORTS[-1][2]


def test_notes_are_kept_once_and_come_before_the_warnings():
    md = QtMetadata((), 8, False, ("core warning",))
    analysis = plugin.Analysis(md)
    assert analysis.reported() is md
    analysis.note("adapter note")
    analysis.note("adapter note")
    assert analysis.notes == ["adapter note"]
    assert analysis.reported().warnings == ("adapter note", "core warning")
    assert analysis.md.warnings == ("core warning",)  # the cached metadata is not changed


def test_conflicts_and_walk_cuts_reach_the_report(monkeypatch):
    view, _where = qt_view()
    task = plugin.RecoverTask(view, "methods")
    analysis = task._analysis(task.options)

    def merge(found):
        return {}, ["first conflict"], 3

    def cases(func, internal, *, cancelled=None, notes=None):
        notes.append("walk cut")
        return []

    monkeypatch.setattr(plugin, "merge_bindings", merge)
    monkeypatch.setattr(adapter, "dispatch_cases", cases)
    plugin.find_bindings(task, analysis)
    assert "walk cut" in analysis.notes
    assert any(n.startswith("3 functions were claimed by two members") and "first 3" in n for n in analysis.notes)


def test_connection_notes_reach_the_analysis(monkeypatch):
    view, _where = qt_view()
    task = plugin.RecoverTask(view, "connections")
    analysis = task._analysis(task.options)
    original = adapter.string_uses

    def uses(*args, notes=None, **kwargs):
        notes.append("string note")
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter, "string_uses", uses)
    plugin.find_connections(task, analysis, {})
    assert analysis.notes == ["string note"]


def test_read_notes_reach_the_report_and_the_export(monkeypatch, tmp_path):
    original = adapter.view_inputs

    def inputs(*args, **kwargs):
        made = original(*args, **kwargs)
        made.notes.append("a segment was not searched")
        return made

    monkeypatch.setattr(adapter, "view_inputs", inputs)
    view, _where = qt_view()
    assert plugin.show_report_command(view).completed
    assert "a segment was not searched" in bn.REPORTS[-1][2]
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target))
    assert plugin.export_metadata(view).completed
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["warnings"][0] == "a segment was not searched" and data["search"]["classes"] == 2
    # inputs read again for a cached analysis add their notes once
    analysis = plugin.cached_analysis(view)
    task = plugin.RecoverTask(view, "methods")
    analysis.inputs = None
    plugin._inputs(task, analysis)
    assert analysis.notes.count("a segment was not searched") == 1
    # Parse Meta Object Here shows them as well
    plugin.parse_here(view, _where["counter"].record)
    assert "a segment was not searched" in bn.REPORTS[-1][2]


def test_an_empty_view_report_shows_a_skipped_segment(monkeypatch):
    original = adapter.image_from_view

    def small(bv, max_bytes=adapter.MAX_IMAGE_BYTES, **kwargs):
        return original(bv, 8, **kwargs)

    monkeypatch.setattr(adapter, "image_from_view", small)
    view = bn.BinaryView(b"\x90" * 64)
    assert plugin.recover_all(view).completed
    text = bn.REPORTS[-1][2]
    assert "No Qt meta objects were found" in text and "was not searched" in text


def test_warnings_past_the_log_limit_are_counted_in_the_log(monkeypatch):
    view, _where = qt_view()
    task = plugin.RecoverTask(view, "report")
    analysis = task._analysis(task.options)
    many = tuple(f"warning {n}" for n in range(plugin.MAX_LOGGED_WARNINGS + 7))
    analysis.md = QtMetadata(analysis.md.classes, analysis.md.ptrsize, analysis.md.big_endian, many)
    bn.LOG.clear()
    task._recover(analysis)
    warned = [t for level, t, _g in bn.LOG if level == "warn"]
    assert f"warning {plugin.MAX_LOGGED_WARNINGS - 1}" in warned and f"warning {plugin.MAX_LOGGED_WARNINGS}" \
        not in warned
    assert any(t.startswith("7 more warnings are not logged") for t in warned)
    analysis.md = QtMetadata(analysis.md.classes, analysis.md.ptrsize, analysis.md.big_endian, many[:3])
    bn.LOG.clear()
    task._recover(analysis)
    assert not any("more warnings are not logged" in t for _l, t, _g in bn.LOG)


def test_maximum_classes_description_matches_its_behaviour():
    description = dict(plugin.SETTINGS)["maxClasses"]["description"]
    assert "Keep at most this many meta objects (the lowest addresses)" in description
    readme = (plugin.Path(plugin.__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert "Keeps at most this many meta objects (the lowest addresses)" in readme
    assert "Stops after this many meta objects" not in readme
