"""The byte fixtures: the fixture program of tests/fixtures as each Qt version's moc and each target lay it out.

The fixtures are synthetic: :mod:`synthfixtures` generates them in memory, so
the repository holds no compiled binaries (see tests/fixtures/PROVENANCE.md).
Setting ``QT_META_FIXTURES`` to a directory of fixtures built locally from the
real moc output (``tests/fixtures/build.sh``) adds them to every parametrized
fixture test as ``local:<name>``; such files are never part of the repository.
"""

from __future__ import annotations

import base64
import functools
import gzip
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.metaobject import Layout
from qt_meta.core.recover import layouts_for_format
from qt_meta.core.symbols import Symbol, SymbolTable, meta_class_from_symbol

import synthfixtures

LOCAL_PREFIX = "local:"
LOCAL_DIR = os.environ.get("QT_META_FIXTURES", "")


def _local_names() -> List[str]:
    if not LOCAL_DIR:
        return []
    return sorted(LOCAL_PREFIX + p.name[:-len(".json.gz")] for p in Path(LOCAL_DIR).glob("*.json.gz"))


FIXTURES = sorted(synthfixtures.TARGETS) + _local_names()
ARCH = {"elf-x86_64": "x86_64", "elf-i686": "x86", "elf-aarch64": "aarch64", "elf-s390x": None, "pe-x86_64": "x86_64",
        "pe-i686": "x86"}
#: The classes of tests/fixtures/fixture.h.
CLASSES = ("Counter", "Display", "Point", "Point3", "fx", "fx::Worker")


@dataclass(frozen=True)
class Fixture:
    name: str
    raw: dict

    @property
    def qt_version(self) -> str:
        return self.raw["qt_version"]

    @property
    def revision(self) -> int:
        return self.raw["moc_revision"]

    @property
    def target(self) -> str:
        return self.raw["target"]

    @property
    def format(self) -> str:
        return self.raw["format"]

    @property
    def ptrsize(self) -> int:
        return self.raw["ptrsize"]

    @property
    def big_endian(self) -> bool:
        return self.raw["big_endian"]

    @property
    def arch(self) -> Optional[str]:
        return ARCH[self.target]

    @property
    def windows(self) -> bool:
        return self.format == "PE"

    @property
    def layout(self) -> Layout:
        if self.revision <= 8:
            return Layout.QT5
        return Layout.QT6_INDIRECT if self.windows else Layout.QT6

    @property
    def layouts(self) -> Optional[Tuple[Layout, ...]]:
        return layouts_for_format(self.format)

    def regions(self) -> List[Region]:
        return [Region(r["start"], base64.b64decode(r["data"]), r["name"], True, "w" in r["flags"], "x" in r["flags"])
                for r in self.raw["regions"]]

    def image(self) -> MemoryImage:
        return MemoryImage(self.regions(), ptrsize=self.ptrsize, big_endian=self.big_endian)

    def symbols(self) -> SymbolTable:
        return SymbolTable(Symbol(s["address"], s["name"], s["kind"]) for s in self.raw["symbols"])

    @property
    def truth(self) -> Dict[str, int]:
        return dict(self.raw["truth"])

    def meta_objects(self) -> Dict[str, int]:
        """``{class name: staticMetaObject address}`` from the ground-truth names."""
        out: Dict[str, int] = {}
        for name, addr in self.truth.items():
            meta = meta_class_from_symbol(name)
            if meta is not None and not meta.getter and "imp_" not in name:
                out[meta.class_name] = addr
        return out

    def function(self, *fragments: str) -> Optional[int]:
        """The address of the first truth symbol containing every fragment (static initializers left out)."""
        for name, addr in sorted(self.truth.items()):
            if all(fragment in name for fragment in fragments) and "imp_" not in name and \
                    not name.lstrip("_").startswith("GLOBAL__sub"):
                return addr
        return None


@functools.lru_cache(maxsize=None)
def load(name: str) -> Fixture:
    if name.startswith(LOCAL_PREFIX):
        with gzip.open(Path(LOCAL_DIR) / f"{name[len(LOCAL_PREFIX):]}.json.gz", "rb") as handle:
            return Fixture(name, json.loads(handle.read().decode("utf-8")))
    return Fixture(name, synthfixtures.build(name))
