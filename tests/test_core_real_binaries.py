"""Optional: the analysis on real Qt binaries (ELF shared objects, PE DLLs and executables).

Skipped unless ``QT_META_REAL_BINARIES`` names a directory (searched for
``*.dll``, ``*.exe`` and ``*.so*`` files) or ``os.pathsep``-separated files.
Every ``staticMetaObject`` a binary exports must be found at its address, and
nearly every superclass must resolve.  The binaries are loaded with the
fixture reducer's loaders (relocations applied, imports named).
"""

from __future__ import annotations

import os
import struct
import sys
import time
from pathlib import Path
from typing import Dict, List

import pytest

from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.model import UNKNOWN
from qt_meta.core.recover import AnalysisOptions, analyze_image, layouts_for_format
from qt_meta.core.symbols import Symbol, SymbolTable, meta_class_from_symbol

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import reduce  # noqa: E402  (tests/fixtures/reduce.py)

SETTING = os.environ.get("QT_META_REAL_BINARIES", "")


def _files() -> List[Path]:
    if not SETTING:
        return []
    found: List[Path] = []
    for part in SETTING.split(os.pathsep):
        path = Path(part)
        if path.is_dir():
            found += sorted(p for p in path.iterdir() if p.is_file() and
                            (p.suffix.lower() in (".dll", ".exe") or ".so" in p.name))
        elif path.is_file():
            found.append(path)
    return found


FILES = _files()
pytestmark = pytest.mark.skipif(not FILES, reason="set QT_META_REAL_BINARIES to Qt binaries to run")


def _pe_exports(blob: bytes, image: "reduce.Image") -> Dict[str, int]:
    pe = struct.unpack_from("<I", blob, 0x3C)[0]
    opt = pe + 24
    is64 = struct.unpack_from("<H", blob, opt)[0] == 0x20B
    rva = struct.unpack_from("<I", blob, opt + (112 if is64 else 96))[0]
    base = image.image_base
    if not rva:
        return {}

    def read(address: int, size: int) -> bytes:
        section = image.section_at(base + address)
        if section is None:
            return b"\0" * size
        offset = base + address - section["start"]
        return bytes(section["data"][offset:offset + size])

    def cstr(address: int) -> str:
        out = b""
        while True:
            chunk = read(address + len(out), 64)
            end = chunk.find(b"\0")
            if end >= 0:
                return (out + chunk[:end]).decode(errors="replace")
            out += chunk

    nfunc, nnames, functions, names, ordinals = struct.unpack("<IIIII", read(rva + 20, 20))
    out = {}
    for index in range(nnames):
        name = cstr(struct.unpack("<I", read(names + 4 * index, 4))[0])
        ordinal = struct.unpack("<H", read(ordinals + 2 * index, 2))[0]
        out[name] = base + struct.unpack("<I", read(functions + 4 * ordinal, 4))[0]
    return out


def _elf_exports(blob: bytes) -> Dict[str, int]:
    is64 = blob[4] == 2
    e = ">" if blob[5] == 2 else "<"
    shoff = struct.unpack_from(e + ("Q" if is64 else "I"), blob, 0x28 if is64 else 0x20)[0]
    entsize, count, _strndx = struct.unpack_from(e + "HHH", blob, 0x3A if is64 else 0x2E)
    headers = [struct.unpack_from(e + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII"), blob, shoff + i * entsize)
               for i in range(count)]
    out = {}
    for header in headers:
        if header[1] != 11:  # SHT_DYNSYM
            continue
        strtab = headers[header[6]][4]
        size = 24 if is64 else 16
        for index in range(header[5] // size):
            offset = header[4] + index * size
            if is64:
                name, _info, _other, shndx, value, _size = struct.unpack_from(e + "IBBHQQ", blob, offset)
            else:
                name, value, _size, _info, _other, shndx = struct.unpack_from(e + "IIIBBH", blob, offset)
            if shndx:
                start = strtab + name
                out[blob[start:blob.index(b"\0", start)].decode(errors="replace")] = value
    return out


@pytest.mark.parametrize("path", FILES, ids=[p.name for p in FILES])
def test_real_binary(path):
    blob = path.read_bytes()
    pe = blob[:2] == b"MZ"
    loaded = reduce.load_pe(blob) if pe else reduce.load_elf(blob)
    exports = _pe_exports(blob, loaded) if pe else _elf_exports(blob)
    symbols = [Symbol(s["address"], s["name"], s["kind"]) for s in loaded.symbols]
    for name, address in sorted(loaded.externs.items(), key=lambda item: item[1]):
        symbols.append(Symbol(address, name, "external"))
    regions = [Region(s["start"], bytes(s["data"]), s["name"], True, "w" in s["flags"], "x" in s["flags"])
               for s in loaded.sections]
    if loaded.externs:
        lo = min(loaded.externs.values())
        regions.append(Region(lo, bytes(max(loaded.externs.values()) + loaded.ptrsize - lo), "extern"))
    image = MemoryImage(regions, ptrsize=loaded.ptrsize, big_endian=loaded.big)
    arch = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "aarch64", 62: "x86_64", 3: "x86", 183: "aarch64"}.get(
        loaded.machine)
    started = time.perf_counter()
    md = analyze_image(image, symbols=SymbolTable(symbols), arch=arch,
                       options=AnalysisOptions(layouts=layouts_for_format("PE" if pe else "ELF"), runtime_links=pe))
    elapsed = time.perf_counter() - started
    exported = {}
    for name, address in exports.items():
        meta = meta_class_from_symbol(name)
        if meta is not None and not meta.getter:
            exported[meta.class_name] = address
    found = {cls.name: cls.address for cls in md.classes}
    missing = sorted(name for name, address in exported.items() if found.get(name) != address)
    assert not missing, missing[:20]
    unknown = [cls.name for cls in md.classes if cls.superclass.kind == UNKNOWN]
    assert len(unknown) <= max(2, len(md.classes) // 50), unknown[:20]
    if os.environ.get("QT_META_PERF"):  # opt-in wall-clock bound, checked after the correctness checks
        assert elapsed < 120
