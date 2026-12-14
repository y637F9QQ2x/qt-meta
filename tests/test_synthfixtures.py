"""The synthetic fixtures, and the rule that the repository ships no compiled or third-party test data."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

import synthfixtures
from qtfixtures import CLASSES, load

ROOT = Path(__file__).resolve().parent.parent
SKIPPED_DIRS = {".git", "__pycache__", ".pytest_cache", "htmlcov"}
#: Suffixes of compiled code, archives and compressed blobs, none of which the repository may hold.
BINARY_SUFFIXES = {".gz", ".zip", ".xz", ".bz2", ".7z", ".tar", ".bin", ".exe", ".dll", ".so", ".dylib", ".o", ".a",
                   ".obj", ".lib", ".pyc", ".bndb", ".elf", ".dmp"}
TEXT_SUFFIXES = {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".txt", ".sh", ".h", ".cpp", ".cfg", ".ini"}


def _shipped_files(root: Path = ROOT):
    # a local virtual environment (any directory holding pyvenv.cfg) is never shipped
    venvs = [cfg.parent for cfg in root.rglob("pyvenv.cfg")]
    for path in root.rglob("*"):
        if path.is_file() and not SKIPPED_DIRS & set(path.relative_to(root).parts) and path.name != ".coverage" \
                and not any(venv in path.parents for venv in venvs):
            yield path


def test_shipped_files_skip_local_virtual_environments_only(tmp_path):
    venv = tmp_path / ".venv"
    (venv / "Scripts").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /somewhere\n")
    (venv / "Scripts" / "python.exe").write_bytes(b"MZ")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "tool.exe").write_bytes(b"MZ")
    (tmp_path / "README.md").write_text("x\n")
    shipped = {p.relative_to(tmp_path).as_posix() for p in _shipped_files(tmp_path)}
    assert shipped == {"pkg/tool.exe", "README.md"}


@pytest.mark.parametrize("name", sorted(synthfixtures.TARGETS))
def test_synthetic_fixtures_are_deterministic_small_and_well_formed(name):
    raw = synthfixtures.build(name)
    assert raw == synthfixtures.build(name)
    assert len(gzip.compress(json.dumps(raw, sort_keys=True).encode())) < 64 * 1024
    fx = load(name)
    assert fx.image().dropped == ()
    assert set(fx.meta_objects()) == set(CLASSES)
    regions = {r["name"] for r in raw["regions"]}
    assert {".text", ".rdata", ".idata"} <= regions if fx.windows else {".text", ".rodata", "extern"} <= regions
    assert all(s["kind"] in ("import-slot", "external") for s in raw["symbols"])


def test_the_repository_ships_no_compiled_or_third_party_test_data():
    assert not (ROOT / "tests" / "data").exists()
    blobs = [str(p.relative_to(ROOT)) for p in _shipped_files() if p.suffix.lower() in BINARY_SUFFIXES]
    assert blobs == []
    provenance = (ROOT / "tests" / "fixtures" / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "synthfixtures.py" in provenance and "never committed" in provenance


def test_no_personal_or_machine_paths_in_shipped_files():
    parts = (("C:", "Users", ""), ("C:", "Tools", ""), ("", "home", ""), ("", "Users", ""), ("AppData", "Local"))
    markers = [sep.join(p) for p in parts for sep in ("/", "\\")]  # built at run time so this file passes too
    for path in _shipped_files():
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in ("LICENSE", ".gitignore", ".gitattributes"):
            continue
        text = path.read_text(encoding="utf-8")
        for marker in markers:
            assert marker not in text, f"{path.relative_to(ROOT)}: {marker}"
