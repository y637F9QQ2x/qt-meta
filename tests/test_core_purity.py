"""Static policy checks over the plugin sources (no execution of plugin code)."""

import ast
import io
import tokenize
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "qt_meta"
SOURCES = sorted(PACKAGE.rglob("*.py"))
CORE = [p for p in SOURCES if "core" in p.relative_to(PACKAGE).parts]
ENTRY = ROOT / "__init__.py"
TESTS = sorted((ROOT / "tests").rglob("*.py"))
LOCAL_NAMES = {PACKAGE.name} | {p.stem for p in SOURCES} | {"core"}
STDLIB_FOR_CORE = {"__future__", "bisect", "dataclasses", "enum", "functools", "re", "struct", "types", "typing"}
FORBIDDEN_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "ctypes",
                     "pickle", "marshal", "shelve", "requests", "multiprocessing", "webbrowser", "tomllib", "asyncio"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_TYPING = {"Self", "override", "TypeAliasType", "ReadOnly", "TypeIs"}
POST_310_NODES = {"TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node, node.level, node.module or ""


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_sources_parse_with_python_3_10_grammar(path):
    tree = parse(path)
    assert not [type(n).__name__ for n in ast.walk(tree) if type(n).__name__ in POST_310_NODES]
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Match)], "keep to if/elif for readability"


@pytest.mark.parametrize("path", [p for p in SOURCES if p.name != "__init__.py"], ids=lambda p: p.name)
def test_future_annotations(path):
    tree = parse(path)
    assert any(isinstance(n, ast.ImportFrom) and n.module == "__future__" and
               any(a.name == "annotations" for a in n.names) for n in tree.body)


@pytest.mark.parametrize("path", CORE, ids=lambda p: p.name)
def test_core_is_binary_ninja_free_and_stdlib_only(path):
    for _node, level, module in imports(parse(path)):
        top = module.split(".")[0]
        assert not top.startswith("binaryninja"), f"{path.name} imports {module}"
        if level == 0:
            assert top in STDLIB_FOR_CORE, f"{path.name} imports {module}"
        else:
            assert level == 1, f"{path.name}: core modules import only their siblings"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_package_internal_imports_are_relative(path):
    for _node, level, module in imports(parse(path)):
        if level == 0:
            assert module.split(".")[0] not in LOCAL_NAMES, f"{path.name}: absolute import of {module}"


def test_only_the_adapter_and_plugin_import_binaryninja():
    users = {p.name for p in SOURCES for _n, level, module in imports(parse(p))
             if level == 0 and module.split(".")[0] == "binaryninja"}
    assert users == {"bn_adapter.py", "plugin.py"}


def test_entry_point_shape():
    tree = parse(ENTRY)
    [try_node] = tree.body
    assert isinstance(try_node, ast.Try)
    [handler] = try_node.handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first = try_node.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == f"{PACKAGE.name}.plugin"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_dangerous_code(path):
    tree = parse(path)
    for _node, _level, module in imports(tree):
        assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in FORBIDDEN_CALLS, f"{path.name} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                assert not (func.value.id == "os" and func.attr in {"system", "popen", "startfile", "fork", "forkpty",
                                                                    "remove", "unlink"})
                assert not (func.value.id == "os" and func.attr.startswith(("exec", "spawn")))
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {a.name for a in node.names} & FORBIDDEN_TYPING
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}
    assert not os_call_violations(tree), f"{path.name}: {os_call_violations(tree)}"


OS_FORBIDDEN = {"system", "popen", "startfile", "fork", "forkpty", "remove", "unlink"}


def _os_forbidden(name):
    return name in OS_FORBIDDEN or name.startswith(("exec", "spawn"))


def os_call_violations(tree):
    """Forbidden ``os`` functions reached through ``from os import ...`` or an ``import os as X`` alias."""
    found = []
    aliases = {"os"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update(a.asname for a in node.names if a.name == "os" and a.asname)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "os":
            found.extend(f"from os import {a.name}" for a in node.names if a.name == "*" or _os_forbidden(a.name))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases \
                and _os_forbidden(node.attr):
            found.append(f"{node.value.id}.{node.attr}")
    return found


@pytest.mark.parametrize("source", [
    "from os import system\nsystem('x')\n",
    "from os import unlink as u\n",
    "from os import execv\n",
    "from os import *\n",
    "import os as o\no.system('x')\n",
    "import os as o\nf = o.spawnl\n",
    "import os\nos.remove('x')\n",
])
def test_os_call_check_catches_indirect_forms(source):
    assert os_call_violations(ast.parse(source))


def test_os_call_check_allows_harmless_os_use():
    assert not os_call_violations(ast.parse("import os as o\nfrom os import path, environ\no.path.join('a')\n"))


def test_core_has_no_module_level_mutable_state():
    """Core modules may define constants, but no module-level lists/dicts/sets that code mutates."""
    for path in CORE:
        tree = parse(path)
        mutable = set()
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                value = node.value
                if isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
                    mutable |= {t.id for t in targets if isinstance(t, ast.Name)}
            if isinstance(node, ast.Global):
                raise AssertionError(f"{path.name} uses global")
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                raise AssertionError(f"{path.name} uses global")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id in mutable and \
                    node.func.attr in {"append", "extend", "update", "add", "pop", "clear", "setdefault", "remove"}:
                raise AssertionError(f"{path.name} mutates module-level {node.func.value.id}")
            if isinstance(node, (ast.Subscript,)) and isinstance(node.ctx, ast.Store) and \
                    isinstance(node.value, ast.Name) and node.value.id in mutable:
                raise AssertionError(f"{path.name} assigns into module-level {node.value.id}")


def _quote(token_text):
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", SOURCES + TESTS + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_fstrings_are_python_3_10_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems


@pytest.mark.parametrize("path", SOURCES + TESTS + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_invisible_or_bidi_characters_in_sources(path):
    text = path.read_text(encoding="utf-8")
    bad = [(i, hex(ord(c))) for i, c in enumerate(text) if unicodedata.category(c) == "Cf"]
    assert not bad, bad


#: The clocks of the ``time`` module an elapsed-time check reads.
CLOCKS = {"time", "time_ns", "monotonic", "monotonic_ns", "perf_counter", "perf_counter_ns", "process_time",
          "process_time_ns", "thread_time", "thread_time_ns"}


def _reads_clock(node, clocks) -> bool:
    """``node`` calls a clock (``time.perf_counter()``, or a clock imported by name) or uses a name set from one."""
    for item in ast.walk(node):
        if isinstance(item, ast.Call):
            func = item.func
            if (isinstance(func, ast.Attribute) and func.attr in CLOCKS and isinstance(func.value, ast.Name)
                    and func.value.id == "time"):
                return True
            if isinstance(func, ast.Name) and func.id in clocks:
                return True
        if isinstance(item, ast.Name) and item.id in clocks:
            return True
    return False


def _perf_gated(test) -> bool:
    """``test`` (an ``if`` condition) reads the opt-in variable ``QT_META_PERF`` (or a ``PERF`` flag set from it)."""
    return any((isinstance(item, ast.Name) and "PERF" in item.id) or
               (isinstance(item, ast.Constant) and item.value == "QT_META_PERF") for item in ast.walk(test))


@pytest.mark.parametrize("path", TESTS, ids=lambda p: str(p.relative_to(ROOT)))
def test_elapsed_time_assertions_are_opt_in(path):
    """No elapsed-time assertion runs in the default suite: each one sits under ``if PERF`` (``QT_META_PERF``).

    GitHub's shared runners under coverage are several times slower than a
    workstation, so a fixed number of seconds fails correct code there; the
    default suite asserts the work bounds functionally instead.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    clocks = {alias.asname or alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and
              node.module == "time" for alias in node.names if alias.name in CLOCKS}
    changed = True
    while changed:  # the names that hold a clock reading or a difference of readings
        changed = False
        for node in ast.walk(tree):
            if (isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and node.value is not None
                    and _reads_clock(node.value, clocks)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for name in ast.walk(target):
                        if isinstance(name, ast.Name) and name.id not in clocks:
                            clocks.add(name.id)
                            changed = True
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    ungated = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assert) or not _reads_clock(node.test, clocks):
            continue
        current, gated = node, False
        while current in parents and not gated:
            parent = parents[current]
            gated = isinstance(parent, ast.If) and current in parent.body and _perf_gated(parent.test)
            current = parent
        if not gated:
            ungated.append(node.lineno)
    assert not ungated, f"elapsed-time assertions outside an `if PERF:` gate at lines {ungated}"


def test_the_opt_in_timing_variable_is_documented():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "| `QT_META_PERF` |" in readme
