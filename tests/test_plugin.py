"""plugin: the commands, tasks, settings and the automatic run (on the fake API)."""

from __future__ import annotations

import json
import threading

import binaryninja as bn
import pytest

from qt_meta import bn_adapter as adapter
from qt_meta import plugin
from qt_meta.core.errors import AnalysisCancelled
from qt_meta.core.metaobject import Layout

from bnviews import (block, call, const, eq, if_, metacall_function, set_activate, switch, var, view_from_fixture,
                     view_from_image)
from mocgen import FClass, FMethod, ImageBuilder, sample_class
from qtfixtures import load


@pytest.fixture(autouse=True)
def _fresh_plugin_state():
    plugin._RUNNING.clear()
    plugin._REGISTERED = False
    plugin._register_settings()
    yield
    plugin._RUNNING.clear()


def qt_view():
    """Counter and Display with a signal body, a qt_static_metacall switch and two connects."""
    builder = ImageBuilder()
    base = builder.extern("_ZN7QObject16staticMetaObjectE")
    counter = builder.add_class(sample_class(), 12, superdata=base)
    display = builder.add_class(FClass("Display", slots=[FMethod("show", params=[("int", "v")])]), 12,
                                superdata=base)
    activate = builder.extern("_ZN11QMetaObject8activateEP7QObjectPKS_iPPv")
    strings = builder.rodata_base + len(builder.rodata)
    builder.rodata += b"\x002valueChanged(int)\0" + b"1show(int)\0"
    signal_body, set_value, show, main = (builder.code(b"\x90" * 64) for _ in range(4))
    view = view_from_image(builder.image(), builder.symbols)
    set_activate(view, signal_body, signal_body + 8, activate, counter.record, 0)
    func, (o, c, ident, a) = metacall_function(view, counter.static_metacall)
    func.hlil_root = block(if_(eq(var(c), const(0)), switch(var(ident), [([0], call(signal_body)),
                                                                          ([3], call(set_value))])))
    dfunc, (o2, c2, ident2, a2) = metacall_function(view, display.static_metacall)
    dfunc.hlil_root = if_(eq(var(c2), const(0)), switch(var(ident2), [([0], call(show))]))
    view.add_fake_function(main)
    view.add_code_ref(main + 4, strings + 1, main)
    view.add_code_ref(main + 12, strings + 20, main)
    view.add_code_ref(main + 40, signal_body, main)   # &Counter::valueChanged
    view.add_code_ref(main + 48, show, main)          # &Display::show
    return view, dict(counter=counter, display=display, signal=signal_body, set_value=set_value, show=show,
                      main=main)


def test_recover_all_end_to_end():
    view, where = qt_view()
    task = plugin.recover_all(view)
    assert task.completed and task.summary.errors == 0
    names = {addr: view.get_function_at(addr).name for addr in (where["signal"], where["set_value"], where["show"])}
    assert names == {where["signal"]: "Counter::valueChanged", where["set_value"]: "Counter::setValue",
                     where["show"]: "Display::show"}
    assert view.get_symbol_at(where["counter"].record).name == "Counter::staticMetaObject"
    main = view.get_function_at(where["main"])
    assert main.comments[where["main"] + 4] == "[qt-meta] connect: Counter::valueChanged(int) -> Display::show(int)"
    assert "pointer to member" in main.comments[where["main"] + 40]
    signal_func = view.get_function_at(where["signal"])
    assert (where["signal"] + 8, where["show"]) in signal_func.code_refs_added
    analysis = plugin.cached_analysis(view)
    assert analysis.methods_done and analysis.connections_done and len(analysis.edges) == 2
    report = bn.REPORTS[-1]
    assert report[0] is view and "## Connections" in report[2] and "Counter::valueChanged" in report[2]
    assert view.analysis_updates == 1


def test_index_of_method_addresses_are_no_connects():
    view, where = qt_view()
    metacall = where["counter"].static_metacall
    # the IndexOfMethod branch of qt_static_metacall takes the addresses of the signals, side by side
    view.add_code_ref(metacall + 0x10, where["signal"], metacall)
    view.add_code_ref(metacall + 0x18, where["set_value"], metacall)
    assert plugin.recover_all(view).completed
    edges = plugin.cached_analysis(view).edges
    assert len(edges) == 2 and all(edge.function != metacall for edge in edges)


def test_push_order_connects_on_32_bit_x86():
    builder = ImageBuilder(ptrsize=4)
    base = builder.extern("_ZN7QObject16staticMetaObjectE")
    builder.add_class(sample_class(), 12, superdata=base)
    builder.add_class(FClass("Display", slots=[FMethod("show", params=[("int", "v")])]), 12, superdata=base)
    strings = builder.rodata_base + len(builder.rodata)
    builder.rodata += b"\x002valueChanged(int)\0" + b"1show(int)\0"
    main = builder.code(b"\x90" * 64)
    view = view_from_image(builder.image(), builder.symbols, arch="x86", platform="linux-x86")
    view.add_fake_function(main)
    view.add_code_ref(main + 4, strings + 20, main)   # push offset "1show(int)"
    view.add_code_ref(main + 10, strings + 1, main)   # push offset "2valueChanged(int)" (no IL for main)
    assert plugin.connection_references(view).completed
    [edge] = plugin.cached_analysis(view).edges
    assert (edge.signal.label, edge.slot.label, edge.site) == ("Counter::valueChanged(int)", "Display::show(int)",
                                                               main + 10)


def test_modes():
    view, where = qt_view()
    plugin.RecoverTask(view, "report").start()
    assert view.get_symbol_at(where["counter"].record) is None and bn.REPORTS
    plugin.label_meta_objects(view)
    assert view.get_symbol_at(where["counter"].record).name == "Counter::staticMetaObject"
    assert view.get_function_at(where["signal"]).name.startswith("sub_")
    plugin.name_methods(view)
    assert view.get_function_at(where["signal"]).name == "Counter::valueChanged"
    assert not view.get_function_at(where["main"]).comments
    plugin.connection_references(view)
    assert view.get_function_at(where["main"]).comments
    with pytest.raises(ValueError):
        plugin.RecoverTask(view, "bogus")


def test_settings_change_what_is_applied():
    view, where = qt_view()
    settings = bn.Settings()
    settings.set_bool("qt_meta.nameMethods", False)
    settings.set_bool("qt_meta.showReport", False)
    settings.set_bool("qt_meta.connectRefs", False)
    options = plugin.Options.from_settings(view)
    assert not options.name_methods and not options.show_report and not options.connect_refs
    plugin.recover_all(view)
    assert view.get_function_at(where["signal"]).name.startswith("sub_") and not bn.REPORTS
    settings.set_integer("qt_meta.maxClasses", 0)
    assert plugin.Options.from_settings().max_classes == 1


def test_options_fallbacks(monkeypatch):
    bn.Settings.reset()
    assert plugin.Options.from_settings() == plugin.Options()
    plugin._register_settings()
    monkeypatch.setattr(bn.Settings, "get_integer", lambda self, key, resource=None: "lots")
    assert plugin.Options.from_settings().max_classes == 50000
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    assert plugin.Options.from_settings().label_tables is True
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    monkeypatch.setattr(bn.Settings, "contains", lambda self, key: False)
    plugin._register_settings()
    assert any("could not be registered" in t for _l, t, _g in bn.LOG)


def test_no_qt_metadata():
    view = bn.BinaryView(b"\x90" * 64, filename="C:\\samples\\plain.exe")
    task = plugin.recover_all(view)
    assert task.completed and bn.REPORTS[-1][1].endswith("plain.exe")
    assert "No Qt meta objects were found" in bn.REPORTS[-1][2]
    bn.Settings().set_bool("qt_meta.showReport", False)
    bn.STATE["ui"] = True
    plugin._RUNNING.clear()
    plugin.RecoverTask(bn.BinaryView(b"\x90" * 64), "all").start()
    assert "No Qt meta objects" in bn.MESSAGES[-1][1]
    reports = len(bn.REPORTS)
    quiet = plugin.RecoverTask(bn.BinaryView(b"\x90" * 64), "all", quiet=True)
    quiet.start()
    assert not quiet.completed and len(bn.REPORTS) == reports


def test_busy_guard_and_failures(monkeypatch):
    view, where = qt_view()
    plugin._RUNNING.add(plugin._view_key(view))
    assert plugin.recover_all(view) is None and "already running" in bn.LOG[-1][1]
    plugin._RUNNING.clear()
    monkeypatch.setattr(plugin.RecoverTask, "start", lambda self: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin.recover_all(view)
    assert not plugin._RUNNING
    monkeypatch.undo()
    monkeypatch.setattr(adapter, "view_inputs", lambda *a, **k: 1 / 0)
    bn.STATE["ui"] = True
    task = plugin.recover_all(view)
    assert not task.completed and "failed" in bn.MESSAGES[-1][1] and not plugin._RUNNING
    assert any("RecoverTask failed" in t for _l, t, _g in bn.LOG)


def test_cancellation():
    view, where = qt_view()
    bn.BackgroundTaskThread.cancel_after = 1
    task = plugin.recover_all(view)
    assert not task.completed and any(t == "cancelled" for _l, t, _g in bn.LOG)
    bn.BackgroundTaskThread.cancel_after = None


def test_cancellation_while_applying(monkeypatch):
    view, where = qt_view()
    task = plugin.RecoverTask(view, "all")
    monkeypatch.setattr(adapter, "apply_metadata", lambda *a, **k: adapter.ApplySummary(cancelled=True))
    task.start()
    assert not task.completed


def test_cache_is_reused_and_dropped_on_rebase():
    view, where = qt_view()
    plugin.RecoverTask(view, "report").start()
    first = plugin.cached_analysis(view)
    plugin.RecoverTask(view, "report").start()
    assert plugin.cached_analysis(view) is first
    view._segments = view._segments[:-1]
    assert plugin.cached_analysis(view) is None
    view._session = None
    assert plugin._cache(view, first) is first

    class Frozen(dict):
        def __setitem__(self, key, value):
            raise RuntimeError("read-only")

    view._session = Frozen()
    plugin._cache(view, first)
    assert any("could not cache" in t for _l, t, _g in bn.LOG)


def test_declarations_and_export(tmp_path):
    view, where = qt_view()
    task = plugin.show_declarations(view)
    assert task.completed and "class Counter : public QObject" in task.text and "```cpp" in bn.REPORTS[-1][2]
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target))
    export = plugin.export_metadata(view)
    assert export.completed
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["version"] == plugin.__version__ and {c["name"] for c in data["classes"]} == {"Counter", "Display"}
    for cls in data["classes"]:  # each class info, as written to the file, is its string table's text
        strings = data["string_tables"][cls["tables"]["string_table"]]["strings"]
        assert len(strings) == cls["tables"]["strings"] and "strings" not in cls
        assert all(strings[i["name_index"]] == i["name"] and strings[i["value_index"]] == i["value"] and
                   not i["clipped"] for i in cls["class_infos"])
    [counter] = [c for c in data["classes"] if c["name"] == "Counter"]
    assert [(i["name"], i["value"]) for i in counter["class_infos"]] == [("Author", 'test "suite"')]
    assert plugin.export_metadata(view) is None  # cancelled file dialog
    bad = plugin.ExportTask(view, str(tmp_path / "missing" / "dir" / "out.json"))
    bad.start()
    assert not bad.completed and any("Could not write" in t for _l, t, _g in bn.LOG)
    empty = bn.BinaryView(b"\x90" * 32)
    assert not plugin.ExportTask(empty, str(target)).start() and not plugin.show_declarations(empty).completed


def test_parse_here():
    fx = load("qt693-pe-x86_64")
    view = view_from_fixture(fx)
    counter = fx.meta_objects()["Counter"]
    task = plugin.parse_here(view, counter)
    assert task.completed and task.cls.name == "Counter" and task.cls.layout is Layout.QT6_INDIRECT
    assert view.get_symbol_at(counter).name == "Counter::staticMetaObject" and "meta object at" in bn.REPORTS[-1][1]
    failed = plugin.parse_here(view, counter + 4)
    assert not failed.completed and "No Qt meta object" in bn.LOG[-1][1]
    with pytest.raises(ValueError):
        plugin.parse_here(None, 1)
    # a class found by hand joins the cached analysis
    plugin.RecoverTask(view, "report").start()
    cached = plugin.cached_analysis(view)
    cached.md = type(cached.md)(tuple(c for c in cached.md.classes if c.name != "Display"), cached.md.ptrsize,
                                cached.md.big_endian)
    display = fx.meta_objects()["Display"]
    plugin.parse_here(view, display)
    assert plugin.cached_analysis(view).md.find("Display") is not None


def test_remove_comments_command():
    view, where = qt_view()
    plugin.recover_all(view)
    bn.STATE["ui"] = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.remove_comments_command(view) is None
    task = plugin.remove_comments_command(view)
    assert task.completed and task.count > 0
    again = plugin.remove_comments_command(view)
    assert again.count == 0 and "nothing was removed" in bn.MESSAGES[-1][1]


def test_automatic_run(monkeypatch):
    view, where = qt_view()
    plugin._on_initial_analysis(view)
    assert view.get_symbol_at(where["counter"].record) is None
    bn.Settings().set_bool("qt_meta.autoRun", True)
    plugin._on_initial_analysis(view)
    assert view.get_symbol_at(where["counter"].record).name == "Counter::staticMetaObject"
    other, _w = qt_view()
    other.store_metadata(adapter.METADATA_KEY, {"classes": 1})
    plugin._on_initial_analysis(other)
    assert other.get_symbol_at(_w["counter"].record) is None
    monkeypatch.setattr(plugin.Options, "from_settings", classmethod(lambda cls, bv=None: 1 / 0))
    plugin._on_initial_analysis(view)
    assert any("automatic run failed" in t for _l, t, _g in bn.LOG)


def test_automatic_run_skips_views_recovered_by_the_first_release():
    bn.Settings().set_bool("qt_meta.autoRun", True)
    view, where = qt_view()
    view.store_metadata(adapter.LEGACY_KEY, {"classes": 1})
    plugin._on_initial_analysis(view)
    assert view.get_symbol_at(where["counter"].record) is None


def test_undo_steps_per_command():
    """Each stage of a command is one undo step, as the README and plugin.json say."""
    view, _where = qt_view()
    assert plugin.recover_all(view).completed and view.undo_groups == 3  # tables, methods, connections
    view, _where = qt_view()
    assert plugin.name_methods(view).completed and view.undo_groups == 2  # qt_static_metacall, then methods
    view, _where = qt_view()
    assert plugin.label_meta_objects(view).completed and view.undo_groups == 1


def test_register_once():
    plugin.register()
    count = len(bn.PluginCommand.registered)
    plugin.register()
    assert len(bn.PluginCommand.registered) == count == len(plugin.COMMANDS)
    assert plugin._has_view(None) is False and plugin._has_address(object(), 3) is True


def test_wrappers():
    def boom(bv):
        raise RuntimeError("bad")

    bn.STATE["ui"] = True
    assert plugin._safe(boom)(None) is None and "bad" in bn.MESSAGES[-1][1]
    assert plugin._safe_check(boom)(None) is False


def test_file_name_and_view_key():
    view = bn.BinaryView(b"", filename="/a/b/c.so")
    assert plugin._file_name(view) == "c.so" and plugin._view_title(view).endswith("c.so")

    class Bare:
        pass

    assert plugin._file_name(Bare()) == "view" and plugin._view_key(Bare())[0] == "object"


# --------------------------------------------------------------------------- launching and cancelling


def test_a_busy_view_constructs_no_task(monkeypatch):
    view, _where = qt_view()
    made = []
    original = bn.BackgroundTaskThread.__init__

    def counting(self, *args, **kwargs):
        made.append(type(self).__name__)
        original(self, *args, **kwargs)

    monkeypatch.setattr(bn.BackgroundTaskThread, "__init__", counting)
    plugin._RUNNING.add(plugin._view_key(view))
    commands = (plugin.recover_all, plugin.label_meta_objects, plugin.name_methods, plugin.connection_references,
                plugin.show_report_command, plugin.show_declarations, plugin.remove_comments_command)
    for command in commands:
        assert command(view) is None
    assert plugin.parse_here(view, 0x10) is None
    bn.queue_response("get_save_filename_input", "out.json")
    assert plugin.export_metadata(view) is None
    # a background task shows in the status bar from its construction: a refused command makes none
    assert made == [] and sum("already running" in t for _l, t, _g in bn.LOG) == len(commands) + 2
    plugin._RUNNING.clear()
    assert plugin.recover_all(view).completed and made == ["RecoverTask"]


def test_a_task_that_cannot_be_made_releases_the_view(monkeypatch):
    view, _where = qt_view()

    def broken(*args, **kwargs):
        raise RuntimeError("no task")

    monkeypatch.setattr(plugin.RecoverTask, "__init__", broken)
    with pytest.raises(RuntimeError):
        plugin.recover_all(view)
    assert not plugin._RUNNING


def test_the_automatic_run_on_a_busy_view_only_logs():
    view, _where = qt_view()
    bn.Settings().set_bool("qt_meta.autoRun", True)
    bn.STATE["ui"] = True
    plugin._RUNNING.add(plugin._view_key(view))
    plugin._on_initial_analysis(view)
    assert bn.MESSAGES == []  # no message box from inside the analysis-completion event
    assert any(level == "warn" and "already running" in t for level, t, _g in bn.LOG)
    assert view.get_symbol_at(_where["counter"].record) is None
    assert plugin.recover_all(view) is None and "already running" in bn.MESSAGES[-1][1]  # a command still says so


def test_cancel_while_waiting_for_analysis():
    view, where = qt_view()
    entered, release, returned = threading.Event(), threading.Event(), threading.Event()
    task = plugin.RecoverTask(view, "all")

    def slow_analysis():
        entered.set()
        task.cancel()  # the user presses Cancel while Binary Ninja is still analyzing
        release.wait(10)
        returned.set()

    view.update_analysis_and_wait = slow_analysis
    try:
        task.start()
        # the task stopped waiting at once: the analysis it was waiting for is still running
        assert entered.is_set() and not returned.is_set()
        assert not task.completed and any(t == "cancelled" for _l, t, _g in bn.LOG)
        assert view.get_function_at(where["signal"]).name.startswith("sub_")  # no method was named
        assert view.get_symbol_at(where["counter"].record).name == "Counter::staticMetaObject"  # stage 1 stays
    finally:
        release.set()
        returned.wait(10)  # let the helper thread end with the analysis it waited for


def test_waiting_for_analysis_reports_its_failure():
    view, _where = qt_view()

    def failing():
        raise RuntimeError("analysis aborted")

    view.update_analysis_and_wait = failing
    task = plugin.recover_all(view)
    assert not task.completed and any("analysis aborted" in t for _l, t, _g in bn.LOG)
    view, where = qt_view()
    view.update_analysis_and_wait = None  # an API without it: the methods are still named
    assert plugin.recover_all(view).completed
    assert view.get_function_at(where["signal"]).name == "Counter::valueChanged"


def test_cancel_while_reading_the_view(monkeypatch):
    view, _where = qt_view()
    assert len(view.segments) > 1
    reads = []
    original = adapter.view_symbols
    monkeypatch.setattr(adapter, "view_symbols", lambda *a, **k: reads.append(1) or original(*a, **k))
    bn.BackgroundTaskThread.cancel_after = 1  # cancelled once the first progress line is shown
    task = plugin.recover_all(view)
    assert not task.completed and any(t == "cancelled" for _l, t, _g in bn.LOG)
    assert reads == []  # stopped between two segments, before the symbols were read
    assert task.progress_history[1].startswith("Qt Metadata Recovery: Reading the view (segment 1/")


def test_stages_report_their_progress():
    view, _where = qt_view()
    task = plugin.recover_all(view)
    assert task.completed
    history = task.progress_history
    for text in ("Reading the view (segment 1/", "Reading qt_static_metacall (0/2)", "Naming methods (0/",
                 "Matching SIGNAL()/SLOT() strings", "Annotating connections (0/"):
        assert any(text in line for line in history), text
    naming = next(i for i, line in enumerate(history) if "Naming methods" in line)
    reading = next(i for i, line in enumerate(history) if "Reading qt_static_metacall" in line)
    annotating = next(i for i, line in enumerate(history) if "Annotating connections" in line)
    assert reading < naming < annotating


def _shared_metacall_view(count: int = 40):
    """``count`` classes whose meta objects all point at one qt_static_metacall."""
    builder = ImageBuilder()
    placed = [builder.add_class(FClass(f"W{i}", slots=[FMethod("run")]), 12) for i in range(count)]
    shared = placed[0].static_metacall
    for item in placed[1:]:
        builder.set_pointer(item.record + 3 * builder.ptrsize, shared)  # the static_metacall field
    target = builder.code(b"\x90" * 16)
    view = view_from_image(builder.image(), builder.symbols)
    func, (o, c, ident, a) = metacall_function(view, shared)
    func.hlil_root = if_(eq(var(c), const(0)), switch(var(ident), [([0], call(target, var(o)))]))
    return view, shared, target


def test_a_shared_qt_static_metacall_is_read_once(monkeypatch):
    view, shared, target = _shared_metacall_view()
    reads = []
    original = adapter.dispatch_cases
    monkeypatch.setattr(adapter, "dispatch_cases", lambda func, *a, **k: reads.append(func.start) or
                        original(func, *a, **k))
    task = plugin.RecoverTask(view, "methods")
    analysis = task._analysis(task.options)
    assert len(analysis.md.classes) == 40 and {c.static_metacall for c in analysis.md.classes} == {shared}
    bindings, _notes = plugin.find_bindings(task, analysis)
    assert reads == [shared]  # was read once per class
    assert bindings[target].member == "run"


def test_finding_bindings_checks_cancel_before_every_class(monkeypatch):
    view, shared, target = _shared_metacall_view()
    task = plugin.RecoverTask(view, "methods")
    analysis = task._analysis(task.options)
    seen = []
    original = adapter.dispatch_cases

    def cancel_after_the_first(func, *args, **kwargs):
        seen.append(func.start)
        task.cancel()
        return original(func, *args, **kwargs)

    monkeypatch.setattr(adapter, "dispatch_cases", cancel_after_the_first)
    with pytest.raises(AnalysisCancelled):
        plugin.find_bindings(task, analysis)
    assert seen == [shared]


def test_an_unreadable_qt_static_metacall_leaves_its_functions_unnamed(monkeypatch):
    view, shared, target = _shared_metacall_view(3)

    def unreadable(*args, **kwargs):
        raise RuntimeError("no IL")

    monkeypatch.setattr(adapter, "dispatch_cases", unreadable)
    task = plugin.name_methods(view)
    assert task.completed and view.get_function_at(target) is None
    assert any("was not read: no IL" in t for _l, t, _g in bn.LOG)
