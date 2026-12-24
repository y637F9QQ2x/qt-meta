"""plugin.json must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
INSTALL_TEXT = "Install via the Extension Manager (Plugins > Manage Extensions)."
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_plugin_json_is_canonical(manifest):
    """plugin.json is written as json.dumps(indent=2, ensure_ascii=False) plus one LF, byte for byte."""
    raw = (ROOT / "plugin.json").read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    expected = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    assert raw.decode("utf-8") == expected


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] and set(manifest["type"]) <= VALID_TYPES and manifest["type"] == ["helper"]
    assert all(isinstance(t, str) for t in manifest["type"]) and len(set(manifest["type"])) == len(manifest["type"])
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) and v for v in manifest["installinstructions"].values())
    for platform in ("Darwin", "Linux", "Windows"):
        assert manifest["installinstructions"][platform] == INSTALL_TEXT, platform
    assert manifest["dependencies"] == {}
    long = manifest["longdescription"]
    assert "## Features" in long and "## Usage" in long and "Plugins > Qt Metadata Recovery" in long
    assert "Settings > Qt Metadata Recovery" in long and len(long) < 4000
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto" and len(manifest["author"]) <= 128


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Qt Metadata Recovery" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Recover Qt classes, signals, slots and properties"
    assert 0 < len(manifest["description"]) <= 50 and "\n" not in manifest["description"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version) and len(version) <= 16
    assert version == "1.0.6"
    from qt_meta import __version__

    assert __version__ == version


def test_license(manifest):
    license_file = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert license_file == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", "pyproject.toml"):
        assert (ROOT / name).is_file(), name
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    assert (ROOT / "qt_meta" / "__init__.py").is_file() and (ROOT / "qt_meta" / "core" / "__init__.py").is_file()


def test_line_endings_and_attributes():
    for name in ("LICENSE", "plugin.json", ".gitattributes", "README.md", "__init__.py"):
        assert bytes([13]) not in (ROOT / name).read_bytes(), name
    assert (ROOT / ".gitattributes").read_text(encoding="utf-8").strip() == "* text=auto eol=lf"
    workflows = ROOT / ".github" / "workflows"
    assert (workflows / "ci.yml").is_file() and (workflows / "release.yml").is_file()


def test_every_command_and_setting_is_documented(manifest):
    from qt_meta import plugin

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for _method, name, _description, _action, _check in plugin.COMMANDS:
        assert name in manifest["longdescription"], name
        assert name in readme, name
    for name, props in plugin.SETTINGS:
        assert f"qt_meta.{name}" in readme and props["title"] in readme, name


def test_undo_steps_are_described_per_stage(manifest):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for text in (manifest["longdescription"], readme):
        flat = " ".join(text.split())
        if "one undo step" in flat:
            assert "each stage of a command is one undo step" in flat
        assert "the changes of a command are one undo step" not in flat


def test_engineering_configuration():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for line in ("fail_under = 90", "branch = true", 'include = ["qt_meta/core/*"]'):
        assert line in pyproject, line
    workflows = ROOT / ".github" / "workflows"
    ci = (workflows / "ci.yml").read_text(encoding="utf-8")
    for text in ("fail-fast: false", "os: [ubuntu-latest, windows-latest]",
                 '["3.10", "3.11", "3.12", "3.13"]'):
        assert text in ci, text
    assert "macos" not in ci.lower()  # macOS runners were dropped from the matrix (cancelled jobs, red runs)
    assert "Vector35/plugin_actions@v1" in (workflows / "release.yml").read_text(encoding="utf-8")


def test_readme_credits_prior_art_without_a_byline():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Kazuma Matsumoto" not in readme
    flat = " ".join(readme.split())
    for name in ("QtREAnalyzer", "QtRE", "QtMetaParser", "Pistelli", "diommsantos", "OSUSecLab", "Haohuang Wen",
                 "Zhiqiang Lin", "fjqisba", "Apache-2.0", "MIT"):
        assert name in readme, name
    assert "not affiliated with or endorsed by" in flat
    assert "No code from these projects is used; this implementation follows the public" in flat
    assert readme.rstrip().endswith("MIT, see [LICENSE](LICENSE).")


def test_no_attribution_or_bylines():
    """The project's rules: no AI attribution anywhere, and no author bylines in prose."""
    texts = [(p, p.read_text(encoding="utf-8")) for p in ROOT.rglob("*")
             if p.is_file() and p.suffix in (".py", ".md", ".json", ".yml", ".toml", ".txt", ".sh", ".h", ".cpp")
             and ".git" not in p.parts]
    for path, text in texts:
        lowered = text.lower()
        for marker in ("co-authored" + "-by", "anthro" + "pic", "cla" + "ude"):
            assert marker not in lowered, f"{path}: {marker}"
        if path.suffix == ".md":
            assert "by kazuma" not in lowered, path
