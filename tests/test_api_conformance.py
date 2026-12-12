"""Keep the fake Binary Ninja API, and the plugin's use of it, honest against the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The module is skipped when no installation is found;
set ``BN_PYTHON_API`` to the directory that contains ``binaryninja/`` to point
it at a specific installation.
"""

from __future__ import annotations

import ast
import functools
import inspect
import os
from pathlib import Path
from typing import Dict, List, Set

import binaryninja as fake
import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "qt_meta"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    if os.environ.get("BN_PYTHON_API"):
        yield Path(os.environ["BN_PYTHON_API"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "highlevelil.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")


@functools.lru_cache(maxsize=None)
def _tree(name: str) -> ast.Module:
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _class(module: str, name: str) -> ast.ClassDef:
    return next(n for n in _tree(module).body if isinstance(n, ast.ClassDef) and n.name == name)


def _real_params(node: ast.FunctionDef) -> List[str]:
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return [n for n in names + [a.arg for a in args.kwonlyargs] if n != "handle"]


def _fake_params(func) -> List[str]:
    params = list(inspect.signature(func).parameters.values())
    names = [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return [n for n in names if n != "handle"]


MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error", "log_alert"],
    "interaction.py": ["get_save_filename_input", "show_message_box", "show_markdown_report"],
    "__init__.py": ["core_ui_enabled"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address", "register_for_function"],
    ("settings.py", "Settings"): ["__init__", "register_group", "register_setting", "contains", "keys", "get_bool",
                                  "get_integer", "get_string", "set_bool", "set_integer"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): [
        "read", "get_function_at", "create_user_function", "update_analysis_and_wait", "define_user_symbol",
        "define_auto_symbol", "get_symbol_at", "get_symbols", "store_metadata", "query_metadata", "get_comment_at",
        "set_comment_at", "undoable_transaction", "begin_undo_actions", "commit_undo_actions",
        "revert_undo_actions", "parse_types_from_string", "parse_type_string", "define_user_type",
        "get_type_by_name", "define_user_data_var", "get_data_var_at", "show_markdown_report", "get_code_refs",
        "get_callees", "get_instruction_length", "get_segment_at"],
    ("function.py", "Function"): ["get_comment_at", "set_comment_at", "get_parameter_at", "get_low_level_il_at",
                                  "get_constants_referenced_by", "add_user_code_ref", "set_user_type",
                                  "get_basic_block_at"],
    ("types.py", "Symbol"): ["__init__"],
    ("types.py", "Type"): ["array"],
    ("binaryview.py", "BinaryViewType"): ["add_binaryview_initial_analysis_completion_event"],
}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "arch", "platform", "view_type", "file", "parent_view",
                                      "segments", "sections", "functions", "address_size", "endianness",
                                      "session_data", "address_comments"],
    ("binaryview.py", "Segment"): ["start", "end", "executable", "readable", "writable", "data_length"],
    ("binaryview.py", "Section"): ["name", "start", "end", "semantics"],
    ("function.py", "Function"): ["start", "name", "symbol", "arch", "platform", "view", "comments", "basic_blocks",
                                  "parameter_vars", "hlil", "is_thunk", "type"],
    ("filemetadata.py", "FileMetadata"): ["filename", "session_id"],
    ("binaryview.py", "CoreDataVariable"): ["type", "auto_discovered"],
    ("binaryview.py", "ReferenceSource"): ["function", "arch", "address"],
    ("types.py", "CoreSymbol"): ["name", "short_name", "full_name", "raw_name", "address", "auto", "type"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled", "finished", "can_cancel"],
    ("variable.py", "RegisterValue"): ["value", "type"],
    ("variable.py", "ConstantReference"): ["value", "size", "pointer", "intermediate"],
    ("basicblock.py", "BasicBlock"): ["start", "end"],
    ("highlevelil.py", "HighLevelILFunction"): ["root"],
    ("highlevelil.py", "HighLevelILInstruction"): ["operation", "detailed_operands", "address"],
    ("lowlevelil.py", "LowLevelILInstruction"): ["operation"],
}
ENUMS = ["Endianness", "SegmentFlag", "SectionSemantics", "SettingsScope", "SymbolType", "SymbolBinding",
         "MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "MetadataStoreFlag", "RegisterValueType",
         "LowLevelILOperation", "HighLevelILOperation"]
#: The operands the adapter reads, per HLIL operation.
ROLES = {
    "HLIL_IF": ["condition", "true", "false"],
    "HLIL_SWITCH": ["condition", "default", "cases"],
    "HLIL_CASE": ["values", "body"],
    "HLIL_BLOCK": ["body"],
    "HLIL_CMP_E": ["left", "right"],
    "HLIL_CMP_NE": ["left", "right"],
    "HLIL_VAR": ["var"],
    "HLIL_CONST": ["constant"],
    "HLIL_CONST_PTR": ["constant"],
    "HLIL_IMPORT": ["constant"],
    "HLIL_CALL": ["dest", "params"],
    "HLIL_TAILCALL": ["dest", "params"],
    "HLIL_ZX": ["src"],
    "HLIL_SX": ["src"],
    "HLIL_LOW_PART": ["src"],
    "HLIL_VAR_INIT": ["dest", "src"],
    "HLIL_ASSIGN": ["dest", "src"],
}


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(module, cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    fake_names = _fake_params(method)
    real_names = _real_params(real)
    assert fake_names[:len(real_names)] == real_names


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_exist(module, cls, name):
    real = _class(module, cls)
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    annotated = {n.target.id for n in real.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
    assert name in defined | annotated, f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class("enums.py", name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _operation_classes() -> Dict[str, str]:
    for node in _tree("highlevelil.py").body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ILInstruction" for t in node.targets):
            return {key.attr: value.id for key, value in zip(node.value.keys, node.value.values)}
    raise AssertionError("highlevelil.ILInstruction was not found")


def _roles(cls: str) -> List[str]:
    seen: Set[str] = set()
    pending = [cls]
    while pending:
        name = pending.pop(0)
        if name in seen:
            continue
        seen.add(name)
        node = _class("highlevelil.py", name)
        for item in node.body:
            if isinstance(item, ast.FunctionDef) and item.name == "detailed_operands":
                tuples = [n for n in ast.walk(item) if isinstance(n, ast.Tuple) and n.elts and
                          isinstance(n.elts[0], ast.Constant)]
                return [t.elts[0].value for t in tuples]
        pending.extend(base.id for base in node.bases if isinstance(base, ast.Name) and base.id.startswith("HighLevelIL"))
    return []


@pytest.mark.parametrize("operation, roles", sorted(ROLES.items()))
def test_hlil_operand_roles(operation, roles):
    assert _roles(_operation_classes()[operation]) == roles


def _exported_names() -> Set[str]:
    names: Set[str] = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                tree = _tree(f"{node.module}.py")
                found = None
                for item in tree.body:
                    if isinstance(item, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in item.targets):
                        found = set(ast.literal_eval(item.value))
                names |= found if found is not None else {n.name for n in tree.body
                                                          if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def _uses(prefix: str) -> Set[str]:
    used = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == prefix:
                used.add(node.attr)
    return used


def test_every_binaryninja_name_the_plugin_uses_is_exported():
    used = _uses("bn")
    assert {"PluginCommand", "Settings", "BackgroundTaskThread", "Symbol", "SymbolType", "Type"} <= used
    assert used <= _exported_names()
    assert used <= set(dir(fake))


def _calls_on(name: str) -> Set[str]:
    called = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id == name:
                called.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and \
                    len(node.args) >= 2 and isinstance(node.args[0], ast.Name) and node.args[0].id == name and \
                    isinstance(node.args[1], ast.Constant):
                called.add(node.args[1].value)
    return called


def test_view_methods_the_plugin_calls_exist():
    real = _class("binaryview.py", "BinaryView")
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    called = _calls_on("bv")
    assert called and called <= defined, called - defined


def test_function_methods_the_adapter_calls_exist():
    real = _class("function.py", "Function")
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    called = _calls_on("func") - {"start"}
    assert called and called <= defined, called - defined
