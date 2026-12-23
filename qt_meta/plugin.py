"""Plugin registration (commands, settings) and the command implementations.

Every command that reads the whole view runs as a cancellable background
task.  The analysis of a view is kept for the session (in
``bv.session_data``) so the report, the declarations and the export do not
search the view again; it is dropped when the view's segments change.  Only
one task runs per view at a time.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import threading
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from . import __version__
from . import bn_adapter as adapter
from .core.connect import ConnectEdge, MethodIndex, pair_address_uses, pair_string_uses
from .core.errors import AnalysisCancelled, ParseError
from .core.metacall import Binding, DispatchCase, bind_dispatch, bind_signals, merge_bindings
from .core.model import QtMetadata
from .core.recover import analyze_image, parse_class_at
from .core.report import MAX_REPORT_WARNINGS, declarations_text, metadata_export, metadata_markdown, metadata_plaintext
from .core.resolve import Resolver

__all__ = ["MENU", "SETTINGS_GROUP", "DeclarationsTask", "ExportTask", "Options", "ParseHereTask", "RecoverTask",
           "RemoveCommentsTask", "register"]

MENU = "Qt Metadata Recovery"
SETTINGS_GROUP = "qt_meta"
CACHE_KEY = "qt_meta.analysis"
#: Seconds between two cancellation checks while Binary Ninja's analysis is awaited.
ANALYSIS_POLL_SECONDS = 0.1
#: Warnings a recovery writes to the log (the report lists more, the export all of them).
MAX_LOGGED_WARNINGS = 50
#: Notes of one kind (skipped segments, cut walks) the report and the export list; the rest are counted in one line.
MAX_NOTES_PER_KIND = 5
NO_ACTIVATE_NOTE = ("QMetaObject::activate was not found (no import or symbol names it); the signal functions are "
                    "not named and emits are not commented")

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("labelTables", {
        "title": "Name meta objects and tables",
        "type": "boolean",
        "default": True,
        "description": ("Name each Class::staticMetaObject, qt_meta_stringdata_Class and qt_meta_data_Class "
                        "where no name other than an analysis default exists."),
    }),
    ("typeTables", {
        "title": "Type meta objects and tables",
        "type": "boolean",
        "default": True,
        "description": ("Define the QMetaObject and moc table structs and apply them to every meta object, string "
                        "table and data array (data you typed yourself is kept)."),
    }),
    ("commentClasses", {
        "title": "Comment meta objects",
        "type": "boolean",
        "default": True,
        "description": "Comment each meta object with its class, base class and member counts.",
    }),
    ("nameMethods", {
        "title": "Name methods",
        "type": "boolean",
        "default": True,
        "description": ("Name qt_static_metacall, the signal functions (from their QMetaObject::activate call) "
                        "and the slots, invokable methods, constructors and property accessors that "
                        "qt_static_metacall dispatches to. Only analysis-generated names (sub_...) are "
                        "replaced."),
    }),
    ("typeMethods", {
        "title": "Type methods",
        "type": "boolean",
        "default": True,
        "description": ("Give qt_static_metacall and the named methods C prototypes where the parameter passing "
                        "is unambiguous (methods taking or returning class types of unknown layout are only "
                        "named)."),
    }),
    ("connectRefs", {
        "title": "Connection references",
        "type": "boolean",
        "default": True,
        "description": ("Comment connect() calls (SIGNAL()/SLOT() strings, and pointer-to-member connects as a best "
                        "effort) and emits, and add cross-references from each signal to the slots connected to "
                        "it."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after recovery.",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
    ("maxClasses", {
        "title": "Maximum classes",
        "type": "number",
        "default": 50000,
        "minValue": 1,
        "maxValue": 1000000,
        "description": ("Keep at most this many meta objects (the lowest addresses); the report says how many "
                        "were left out."),
    }),
    ("autoRun", {
        "title": "Run automatically",
        "type": "boolean",
        "default": False,
        "description": ("Run Recover All when the initial analysis of a newly opened binary finishes (views without "
                        "Qt metadata, and views recovered before, are left alone)."),
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    label_tables: bool = True
    type_tables: bool = True
    comment_classes: bool = True
    name_methods: bool = True
    type_methods: bool = True
    connect_refs: bool = True
    show_report: bool = True
    max_classes: int = 50000
    auto_run: bool = False

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str, getter: str):
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), bv)
            except Exception:  # API differences: fall back to the default
                return _DEFAULTS[name]

        try:
            max_classes = max(1, min(1_000_000, int(read("maxClasses", "get_integer"))))
        except (TypeError, ValueError):
            max_classes = int(_DEFAULTS["maxClasses"])
        return cls(label_tables=bool(read("labelTables", "get_bool")), type_tables=bool(read("typeTables", "get_bool")),
                   comment_classes=bool(read("commentClasses", "get_bool")),
                   name_methods=bool(read("nameMethods", "get_bool")), type_methods=bool(read("typeMethods", "get_bool")),
                   connect_refs=bool(read("connectRefs", "get_bool")), show_report=bool(read("showReport", "get_bool")),
                   max_classes=max_classes, auto_run=bool(read("autoRun", "get_bool")))

    def apply_options(self, mode: str) -> adapter.ApplyOptions:
        tables = mode in ("all", "label")
        methods = mode in ("all", "methods")
        return adapter.ApplyOptions(label_tables=tables and self.label_tables, type_tables=tables and self.type_tables,
                                    comment_classes=tables and self.comment_classes,
                                    name_metacall=(tables or methods) and self.name_methods,
                                    name_methods=methods and self.name_methods,
                                    type_methods=self.type_methods and (tables or methods),
                                    connect_refs=mode in ("all", "connections") and self.connect_refs)


def _file_name(bv) -> str:
    raw = str(getattr(getattr(bv, "file", None), "filename", "") or "view")
    return raw.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _view_title(bv) -> str:
    return f"{MENU}: {_file_name(bv)}"


def _notify(text: str, *, level: str = "info", quiet: bool = False) -> None:
    adapter.log(level, text)
    if not quiet and adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


# --------------------------------------------------------------------------- per-view state


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _layout_key(bv) -> Tuple:
    segments = tuple((s.start, s.end) for s in (getattr(bv, "segments", None) or []))
    return getattr(bv, "start", 0), getattr(bv, "end", 0), segments


def _session(bv) -> Optional[Dict]:
    data = getattr(bv, "session_data", None)
    return data if isinstance(data, dict) else None


@dataclass
class Analysis:
    """What one recovery found: the metadata, the function bindings and the connections."""

    md: QtMetadata
    bindings: Dict[int, Binding] = field(default_factory=dict)
    edges: List[ConnectEdge] = field(default_factory=list)
    methods_done: bool = False
    connections_done: bool = False
    inputs: Optional[adapter.ViewInputs] = None
    signal_sites: Dict[int, int] = field(default_factory=dict)
    #: What reading the view and its IL left out (limits the core does not see); shown with the warnings.
    notes: List[str] = field(default_factory=list)
    #: The notes each pass (``bindings``, ``connections``) added in its last run.
    pass_notes: Dict[str, List[str]] = field(default_factory=dict, repr=False)

    def note(self, text: str, pass_name: Optional[str] = None) -> None:
        """Add ``text`` once; a note of ``pass_name`` is dropped when that pass runs again."""
        if pass_name is not None:
            owned = self.pass_notes.setdefault(pass_name, [])
            if text not in owned:
                owned.append(text)
        if text not in self.notes:
            self.notes.append(text)

    def begin_pass(self, pass_name: str) -> None:
        """Drop the notes the last run of ``pass_name`` added (the new run adds those that still hold)."""
        dropped = set(self.pass_notes.pop(pass_name, ()))
        if dropped:
            kept = {text for texts in self.pass_notes.values() for text in texts}
            self.notes = [text for text in self.notes if text not in dropped or text in kept]

    def reported(self) -> QtMetadata:
        """The metadata with :attr:`notes` ahead of its warnings, for the report and the export."""
        if not self.notes:
            return self.md
        return dataclasses.replace(self.md, warnings=tuple(self.notes) + tuple(self.md.warnings))


def _capped_notes(texts: Sequence[str], what: str) -> List[str]:
    """The first :data:`MAX_NOTES_PER_KIND` of ``texts`` and one line counting the rest (the log has every one)."""
    if len(texts) <= MAX_NOTES_PER_KIND:
        return list(texts)
    return list(texts[:MAX_NOTES_PER_KIND]) + [f"{len(texts) - MAX_NOTES_PER_KIND} more {what} (the log lists them)"]


def _read_notes(inputs: adapter.ViewInputs) -> List[str]:
    return _capped_notes(inputs.notes, "notes about reading the view")


def cached_analysis(bv) -> Optional[Analysis]:
    data = _session(bv)
    entry = data.get(CACHE_KEY) if data is not None else None
    if not entry or entry[0] != _layout_key(bv):
        return None
    return entry[1]


def _cache(bv, analysis: Analysis) -> Analysis:
    data = _session(bv)
    if data is not None:
        try:
            data[CACHE_KEY] = (_layout_key(bv), analysis)
        except Exception as exc:  # the session store is an optimization only
            adapter.log("debug", f"could not cache the analysis: {exc}")
    return analysis


def _launch(bv, factory: Callable[[], "_Task"], *, quiet: bool = False) -> Optional["_Task"]:
    """Start the task ``factory`` makes, unless a task already runs on ``bv``.

    The view is reserved before the task is made: a Binary Ninja background
    task shows in the status bar from the moment it is constructed, so a
    command refused because the view is busy constructs none.  ``quiet`` (the
    automatic run) only logs the refusal.
    """
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        _notify(f"{MENU} is already running on {_file_name(bv)}. Wait for it to finish (or cancel it in the status "
                "bar) and try again.", level="warn", quiet=quiet)
        return None
    try:
        task = factory()
        task.guard = key
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    def __init__(self, bv, label: str) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.guard: Optional[object] = None
        self.completed = False

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self._run()
        except AnalysisCancelled:
            adapter.log("warn", "cancelled")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _analysis(self, options: "Options") -> Analysis:
        """The cached analysis of the view, or a new search (with run-time superclass links resolved)."""
        cached = cached_analysis(self.bv)
        if cached is not None:
            return cached
        inputs = adapter.view_inputs(self.bv, max_classes=options.max_classes, cancelled=self._cancelled,
                                     progress=self._progress)
        md = analyze_image(inputs.image, symbols=inputs.symbols, scan_ranges=inputs.scan_ranges,
                           options=inputs.options, arch=inputs.arch, progress=self._progress,
                           should_cancel=self._cancelled)
        if md.classes:
            resolver = Resolver(inputs.image, inputs.symbols, {c.address: c.parsed for c in md.classes}, inputs.arch,
                                inputs.options.runtime_links)
            md = adapter.resolve_runtime_links(self.bv, md, resolver, cancelled=self._cancelled)
        return _cache(self.bv, Analysis(md, inputs=inputs, notes=_read_notes(inputs)))


def _inputs(task: _Task, analysis: Analysis) -> adapter.ViewInputs:
    if analysis.inputs is None:
        analysis.inputs = adapter.view_inputs(task.bv, cancelled=task._cancelled, progress=task._progress)
        for text in _read_notes(analysis.inputs):
            analysis.note(text)
    return analysis.inputs


def _dispatch_cases(task: _Task, address: int, internal,
                    notes: Optional[List[str]] = None) -> Optional[List[DispatchCase]]:
    """The switch cases of the ``qt_static_metacall`` at ``address`` (``None`` when it cannot be read)."""
    func = task.bv.get_function_at(address)
    if func is None:
        return None
    try:
        return adapter.dispatch_cases(func, internal, cancelled=task._cancelled, notes=notes)
    except AnalysisCancelled:
        raise
    except Exception as exc:  # an IL the adapter cannot read: the functions stay unnamed
        adapter.log("debug", f"the qt_static_metacall at {address:#x} was not read: {exc}")
        return None


def find_bindings(task: _Task, analysis: Analysis) -> Tuple[Dict[int, Binding], List]:
    """Signal functions (activate calls) and dispatched functions (qt_static_metacall switches).

    A ``qt_static_metacall`` that several meta objects point to is read once;
    cancellation is checked before every class.  Limits met on the way (no
    ``QMetaObject::activate`` while classes declare signals, a walk cut
    short, functions claimed twice) are added to the analysis notes.
    """
    bv = task.bv
    md = analysis.md
    inputs = _inputs(task, analysis)
    no_activate = not inputs.activate and any(cls.moc.signals for cls in md.classes)
    if no_activate:
        adapter.log("warn", NO_ACTIVATE_NOTE)
    task._progress("Finding signal functions")
    calls = adapter.activate_calls(bv, inputs.activate, progress=task._progress, cancelled=task._cancelled)
    signal_bindings, notes = bind_signals(calls, md.by_address)
    found: List[Binding] = list(signal_bindings)
    internal = adapter.is_internal_function(bv)
    read: Dict[int, Optional[List[DispatchCase]]] = {}  # qt_static_metacall address -> its cases
    walk_notes: List[str] = []
    for index, cls in enumerate(md.classes):
        if task._cancelled():
            raise AnalysisCancelled("cancelled")
        if not index % 32:
            task._progress(f"Reading qt_static_metacall ({index}/{len(md.classes)})")
        if not cls.static_metacall:
            continue
        if cls.static_metacall not in read:
            read[cls.static_metacall] = _dispatch_cases(task, cls.static_metacall, internal, walk_notes)
        cases = read[cls.static_metacall]
        if cases is None:
            continue
        try:
            found.extend(bind_dispatch(cls, cases))
        except Exception as exc:
            adapter.log("debug", f"{cls.name}: qt_static_metacall not read: {exc}")
    analysis.begin_pass("bindings")  # after the last cancellation check: a cancelled run keeps the old notes
    if no_activate:
        analysis.note(NO_ACTIVATE_NOTE, "bindings")
    for text in _capped_notes(walk_notes, "qt_static_metacall walks stopped early"):
        analysis.note(text, "bindings")
    merged, conflicts, total = merge_bindings(found)
    for text in conflicts[:20]:
        adapter.log("warn", text)
    if total > len(conflicts[:20]):
        adapter.log("warn", f"{total - len(conflicts[:20])} more functions were claimed by two members "
                            f"({total} conflicts in all); each kept its best claim")
    if total:
        analysis.note(f"{total} functions were claimed by two members; each kept its best claim (the log lists "
                      f"the first {min(total, 20)})", "bindings")
    analysis.signal_sites = {c.function: c.site for c in calls if c.function in merged}
    return merged, notes


def find_connections(task: _Task, analysis: Analysis, functions: Dict[Tuple[str, int], int]
                     ) -> Tuple[List[ConnectEdge], List]:
    bv = task.bv
    md = analysis.md
    inputs = _inputs(task, analysis)
    task._progress("Finding SIGNAL()/SLOT() strings")
    string_notes: List[str] = []
    _strings, uses = adapter.string_uses(bv, inputs.image, inputs.scan_ranges, cancelled=task._cancelled,
                                         notes=string_notes)
    analysis.begin_pass("connections")
    for text in _capped_notes(string_notes, "notes about the SIGNAL()/SLOT() search"):
        analysis.note(text, "connections")
    # 32-bit x86 pushes the arguments right to left: the slot string is referenced before the signal string
    sender_first = not (inputs.image.ptrsize == 4 and inputs.arch == "x86")
    task._progress("Matching SIGNAL()/SLOT() strings")
    index = MethodIndex(md.classes, should_cancel=task._cancelled)
    edges, unpaired = pair_string_uses(uses, index, sender_first=sender_first)
    refs = adapter.method_refs(md, functions)
    task._progress("Finding pointer-to-member connects")
    metacalls = {cls.static_metacall for cls in md.classes if cls.static_metacall}
    edges += pair_address_uses(adapter.address_uses(bv, refs, cancelled=task._cancelled), refs,
                               skip_functions=metacalls)
    return edges, unpaired


class RecoverTask(_Task):
    """Recover and apply what ``mode`` selects: ``all``, ``label``, ``methods``, ``connections`` or ``report``.

    ``quiet`` (the automatic run) shows no message boxes and nothing at all for views without Qt metadata.
    """

    MODES = ("all", "label", "methods", "connections", "report")

    def __init__(self, bv, mode: str = "all", options: Optional[Options] = None, *, quiet: bool = False) -> None:
        if mode not in self.MODES:
            raise ValueError(f"unknown mode {mode!r}")
        super().__init__(bv, "recovering Qt metadata")
        self.mode = mode
        self.options = options or Options.from_settings(bv)
        self.quiet = quiet
        self.analysis: Optional[Analysis] = None
        self.summary: Optional[adapter.ApplySummary] = None

    def _run(self) -> None:
        analysis = self.analysis = self._analysis(self.options)
        try:
            self._recover(analysis)
        finally:
            analysis.inputs = None  # the memory image is only needed while the task runs

    def _recover(self, analysis: Analysis) -> None:
        options = self.options
        mode = self.mode
        md = analysis.md
        name = _file_name(self.bv)
        report = mode == "report" or options.show_report
        if not md.classes:
            if self.quiet:
                adapter.log("debug", f"no Qt meta objects in {name}; the automatic run did nothing")
                return
            text = f"No Qt meta objects were found in {name}; nothing was changed."
            if report:
                adapter.log("info", text)
            else:
                _notify(text)
        applied: Sequence[Tuple[str, str]] = ()
        if mode != "report" and md.classes:
            apply = options.apply_options(mode)
            summary = self.summary = adapter.apply_metadata(self.bv, md, apply, progress=self._progress,
                                                            cancelled=self._cancelled)
            if summary.cancelled:
                return
            if apply.name_methods or apply.connect_refs:
                self._wait_for_analysis()
                bindings, notes = find_bindings(self, analysis)
                analysis.bindings, analysis.methods_done = bindings, True
                if apply.name_methods:
                    abi = adapter.view_abi(self.bv, _inputs(self, analysis).symbols)
                    adapter.apply_bindings(self.bv, md, bindings, apply, summary, cancelled=self._cancelled, abi=abi,
                                           progress=self._progress)
                if apply.connect_refs:
                    functions = adapter.method_functions(bindings, md)
                    edges, unpaired = find_connections(self, analysis, functions)
                    analysis.edges, analysis.connections_done = edges, True
                    adapter.apply_connections(self.bv, edges, notes, functions, analysis.signal_sites, summary,
                                              string_only=unpaired, cancelled=self._cancelled,
                                              progress=self._progress)
            applied = summary.rows()
            adapter.log("info", f"{name}: {len(md.classes)} Qt classes; " +
                        ", ".join(f"{label.split(' (')[0].lower()} {value}" for label, value in applied if value != "0"))
        shown = analysis.reported()
        show = report and (shown.classes or not self.quiet)
        for warning in md.warnings[:MAX_LOGGED_WARNINGS]:
            adapter.log("warn", warning)
        if len(md.warnings) > MAX_LOGGED_WARNINGS:
            where = ("the report lists them (the export has all of them)"
                     if show and len(shown.warnings) <= MAX_REPORT_WARNINGS else "the export has all of them")
            adapter.log("warn", f"{len(md.warnings) - MAX_LOGGED_WARNINGS} more warnings are not logged; {where}")
        md = shown
        if show:
            title = _view_title(self.bv)
            adapter.show_report(self.bv, title, metadata_markdown(md, title, applied=applied,
                                                                  bindings=analysis.bindings.values(),
                                                                  edges=analysis.edges),
                                metadata_plaintext(md, title, applied=applied, bindings=analysis.bindings.values(),
                                                   edges=analysis.edges))
        self.completed = True

    def _wait_for_analysis(self) -> None:
        """Wait until Binary Ninja's analysis of the view is done, and stop waiting when the task is cancelled.

        ``update_analysis_and_wait`` blocks until the whole pending analysis
        finishes, which can take minutes on a large binary still being
        analyzed; it runs in a helper thread while this task checks for
        Cancel every :data:`ANALYSIS_POLL_SECONDS`.  A cancelled task stops
        waiting (the analysis itself goes on) and raises
        :class:`AnalysisCancelled`; an error of the wait is raised here.
        """
        updater = getattr(self.bv, "update_analysis_and_wait", None)
        if not callable(updater):
            return
        self._progress("Waiting for analysis")
        done = threading.Event()
        failures: List[BaseException] = []

        def wait() -> None:
            try:
                updater()
            except Exception as exc:  # raised in the task below
                failures.append(exc)
            finally:
                done.set()

        threading.Thread(target=wait, name=f"{MENU}: waiting for analysis", daemon=True).start()
        while not done.wait(ANALYSIS_POLL_SECONDS):
            if self._cancelled():
                raise AnalysisCancelled("cancelled while waiting for analysis")
        if failures:
            raise failures[0]


class DeclarationsTask(_Task):
    """Show the recovered classes as C++ declarations."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "writing declarations")
        self.options = options or Options.from_settings(bv)
        self.text = ""

    def _run(self) -> None:
        analysis = self._analysis(self.options)
        analysis.inputs = None
        if not analysis.md.classes:
            _notify(f"No Qt meta objects were found in {_file_name(self.bv)}.", level="warn")
            return
        self.text = declarations_text(analysis.md, analysis.bindings.values())
        title = f"{_view_title(self.bv)} class declarations"
        adapter.show_report(self.bv, title, f"# {title}\n\n```cpp\n{self.text}```\n", self.text)
        self.completed = True


class ExportTask(_Task):
    """Write the recovered metadata (and the functions and connections found so far) to ``path`` as JSON."""

    def __init__(self, bv, path: str, options: Optional[Options] = None) -> None:
        super().__init__(bv, "exporting")
        self.path = path
        self.options = options or Options.from_settings(bv)

    def _run(self) -> None:
        analysis = self._analysis(self.options)
        analysis.inputs = None
        md = analysis.md
        if not md.classes:
            _notify(f"No Qt meta objects were found in {_file_name(self.bv)}; nothing was exported.", level="warn")
            return
        data = metadata_export(analysis.reported(), bindings=analysis.bindings.values(), edges=analysis.edges,
                               tool_version=__version__)
        target = Path(self.path)
        try:
            target.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        except OSError as exc:
            _notify(f"Could not write {target}: {exc}", level="error")
            return
        _notify(f"Exported {len(md.classes)} classes of {_file_name(self.bv)} to {target}.")
        self.completed = True


class ParseHereTask(_Task):
    """Decode the meta object at ``address`` (an explicit request: lenient checks), label it and report it."""

    def __init__(self, bv, address: int, options: Optional[Options] = None) -> None:
        super().__init__(bv, "parsing a meta object")
        self.address = address
        self.options = options or Options.from_settings(bv)
        self.cls = None

    def _run(self) -> None:
        inputs = adapter.view_inputs(self.bv, scan=False, cancelled=self._cancelled, progress=self._progress)
        cached = cached_analysis(self.bv)
        known = {c.address: c.parsed for c in cached.md.classes} if cached is not None else {}
        try:
            cls = self.cls = parse_class_at(inputs.image, self.address, symbols=inputs.symbols,
                                            layouts=inputs.options.layouts, arch=inputs.arch, known=known,
                                            runtime_links=inputs.options.runtime_links,
                                            should_cancel=self._cancelled)
        except ParseError as exc:
            _notify(f"No Qt meta object at {self.address:#x}: {exc}", level="warn")
            return
        md = QtMetadata((cls,), inputs.image.ptrsize, inputs.image.big_endian,
                        tuple(_read_notes(inputs)) + tuple(cls.moc.warnings))
        summary = adapter.apply_metadata(self.bv, md, self.options.apply_options("label"), merge_stored=True)
        if cached is not None and cls.address not in cached.md.by_address:
            merged = tuple(sorted(cached.md.classes + (cls,), key=lambda c: c.address))
            cached.md = dataclasses.replace(cached.md, classes=merged)
        title = f"{_view_title(self.bv)} meta object at {self.address:#x}"
        adapter.show_report(self.bv, title, metadata_markdown(md, title, applied=summary.rows()),
                            metadata_plaintext(md, title, applied=summary.rows()))
        self.completed = True


class RemoveCommentsTask(_Task):
    def __init__(self, bv) -> None:
        super().__init__(bv, "removing comments")
        self.count = 0

    def _run(self) -> None:
        self.count = adapter.remove_comments(self.bv, progress=self._progress, cancelled=self._cancelled)
        name = _file_name(self.bv)
        if self.count:
            _notify(f"Removed the [qt-meta] lines of {self.count} comments in {name}.")
        else:
            _notify(f"No [qt-meta] comment lines were found in {name}; nothing was removed.")
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def recover_all(bv) -> Optional[RecoverTask]:
    """Command: label, type and name everything, and add the connection references."""
    return _launch(bv, lambda: RecoverTask(bv, "all"))  # type: ignore[return-value]


def label_meta_objects(bv) -> Optional[RecoverTask]:
    """Command: label and type the meta objects, their tables and qt_static_metacall."""
    return _launch(bv, lambda: RecoverTask(bv, "label"))  # type: ignore[return-value]


def name_methods(bv) -> Optional[RecoverTask]:
    """Command: name and type the signal, slot, method and accessor functions."""
    return _launch(bv, lambda: RecoverTask(bv, "methods"))  # type: ignore[return-value]


def connection_references(bv) -> Optional[RecoverTask]:
    """Command: comment the connect() calls and emits and add signal-to-slot references."""
    return _launch(bv, lambda: RecoverTask(bv, "connections"))  # type: ignore[return-value]


def show_report_command(bv) -> Optional[RecoverTask]:
    """Command: analyze and report without changing the view."""
    return _launch(bv, lambda: RecoverTask(bv, "report"))  # type: ignore[return-value]


def show_declarations(bv) -> Optional[DeclarationsTask]:
    """Command: show the recovered classes as C++ declarations."""
    return _launch(bv, lambda: DeclarationsTask(bv))  # type: ignore[return-value]


def export_metadata(bv) -> Optional[ExportTask]:
    """Command: ask for a file and write the recovered metadata as JSON."""
    path = bn.get_save_filename_input("Export Qt metadata to", "JSON (*.json)", f"{_file_name(bv)}.qt-meta.json")
    if not path:
        return None
    return _launch(bv, lambda: ExportTask(bv, str(path)))  # type: ignore[return-value]


def parse_here(bv, address: int) -> Optional[ParseHereTask]:
    """Command: decode the meta object that starts at the current address."""
    if bv is None or not isinstance(address, int):
        raise ValueError("Parse Meta Object Here needs a view and an address")
    return _launch(bv, lambda: ParseHereTask(bv, address))  # type: ignore[return-value]


def remove_comments_command(bv) -> Optional[RemoveCommentsTask]:
    """Command: remove the plugin's comment lines (asks first in the UI; one undo step)."""
    if adapter.ui_enabled():
        answer = bn.show_message_box(MENU, "Remove every [qt-meta] comment line from this view? Other comment text "
                                     "is kept, and Undo restores the lines.",
                                     bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
        if answer != bn.MessageBoxButtonResult.YesButton:
            return None
    return _launch(bv, lambda: RemoveCommentsTask(bv))  # type: ignore[return-value]


def _on_initial_analysis(bv) -> None:
    """Analysis-completion event: start Recover All when the ``autoRun`` setting is on."""
    try:
        if not Options.from_settings(bv).auto_run:
            return
        if adapter.view_state_found(bv):
            return  # recovered before (a saved database, possibly from the first release)
        _launch(bv, lambda: RecoverTask(bv, "all", quiet=True), quiet=True)  # no message box from the event
    except Exception as exc:  # an event callback must never raise into the core
        adapter.log("error", f"automatic run failed: {exc}")


def _has_view(bv) -> bool:
    return bv is not None


def _has_address(bv, address) -> bool:
    return bv is not None and isinstance(address, int)


COMMANDS = (
    ("register", "Recover All", "Recover Qt classes from moc metadata; name and type tables, methods and connections",
     recover_all, _has_view),
    ("register", "Label Meta Objects", "Name and type every QMetaObject, its string table, data and qt_static_metacall",
     label_meta_objects, _has_view),
    ("register", "Name Methods", "Name and type the signal, slot, invokable and accessor functions moc dispatches to",
     name_methods, _has_view),
    ("register", "Add Connection References", "Comment connect() calls and emits; add signal-to-slot references",
     connection_references, _has_view),
    ("register", "Show Report (No Changes)", "Report the recovered Qt classes without changing the view",
     show_report_command, _has_view),
    ("register", "Show Class Declarations", "Show the recovered Qt classes as C++ declarations",
     show_declarations, _has_view),
    ("register", "Export Metadata...", "Save the recovered classes, functions and connections as JSON",
     export_metadata, _has_view),
    ("register_for_address", "Parse Meta Object Here", "Decode the QMetaObject that starts at this address",
     parse_here, _has_address),
    ("register", "Remove [qt-meta] Comments", "Remove the [qt-meta] comment lines this plugin added",
     remove_comments_command, _has_view),
)


def register() -> None:
    """Register settings, commands and the automatic-run event once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
    event = getattr(getattr(bn, "BinaryViewType", None), "add_binaryview_initial_analysis_completion_event", None)
    if callable(event):
        event(_on_initial_analysis)
