"""Reduce a locally built fixture binary (ELF or PE) to a JSON byte fixture for the opt-in QT_META_FIXTURES check.

Only build.sh runs this, for local checks against real moc output; the
fixtures it writes stay outside the repository (see PROVENANCE.md in this
folder), and the test suite's own fixtures come from tests/synthfixtures.py.

The output keeps what a disassembler maps (every allocated section at its
address), with the dynamic relocations applied the way a loader would: internal
pointers get the image base added and references to undefined symbols point at
an "extern" region that holds one slot per symbol (Binary Ninja does the same).
Executable code is replaced by zero bytes except for the few functions whose
bytes the analysis reads (the superclass getter functions of Qt 6 Windows
builds), so the fixtures contain metadata, not compiled code.

Only the undefined (imported) symbols are recorded as symbols; the defined ones
from the unstripped binary go to "truth" and are used by the tests as ground
truth, never as analysis input.

    python3 reduce.py --binary fixture --symbols symbols.txt --moc moc_fixture.cpp \
        --qt-version 6.9.3 --target elf-x86_64 --out qt693-elf-x86_64.json.gz
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import re
import struct
from typing import Dict, List, Optional

REVISIONS = {"5.15": 8, "6.2": 10, "6.5": 11, "6.8": 12, "6.9": 13, "6.12": 13}
TRUTH = re.compile(r"staticMetaObject|qt_static_metacall|qt_meta_|qt_metacall|qt_metacast|metaObject|"
                   r"Counter|Worker|Display|Point|2fx|activate|connect")
EXTERN_BASE_PAD = 0x10000
DROP_SECTIONS = re.compile(r"^\.(eh_frame|gcc_except_table|note|interp|gnu\.hash|hash|dynsym|dynstr|gnu\.version|"
                           r"rela?\.|dynamic|comment|debug|symtab|strtab|shstrtab|gnu_debuglink|reloc|edata|idata\$|"
                           r"pdata|xdata|CRT|tls|buildid)")


class Image:
    def __init__(self, ptrsize: int, big_endian: bool) -> None:
        self.ptrsize = ptrsize
        self.big = big_endian
        self.sections: List[dict] = []
        self.externs: Dict[str, int] = {}
        self.symbols: List[dict] = []

    def section_at(self, addr: int) -> Optional[dict]:
        for section in self.sections:
            if section["start"] <= addr < section["start"] + len(section["data"]):
                return section
        return None

    def write_ptr(self, addr: int, value: int, size: Optional[int] = None) -> None:
        size = size or self.ptrsize
        section = self.section_at(addr)
        if section is None:
            return
        fmt = (">" if self.big else "<") + ("Q" if size == 8 else "I")
        offset = addr - section["start"]
        section["data"][offset:offset + size] = struct.pack(fmt, value & ((1 << (8 * size)) - 1))

    def read_ptr(self, addr: int, size: Optional[int] = None) -> int:
        size = size or self.ptrsize
        section = self.section_at(addr)
        if section is None:
            return 0
        fmt = (">" if self.big else "<") + ("Q" if size == 8 else "I")
        offset = addr - section["start"]
        return struct.unpack_from(fmt, section["data"], offset)[0]

    def extern(self, name: str) -> int:
        if name not in self.externs:
            end = max(s["start"] + len(s["data"]) for s in self.sections)
            base = (end + EXTERN_BASE_PAD) & ~0xFFF
            self.externs[name] = base + self.ptrsize * len(self.externs)
        return self.externs[name]


# --------------------------------------------------------------------------- ELF


def load_elf(blob: bytes) -> Image:
    if blob[:4] != b"\x7fELF":
        raise SystemExit("not an ELF file")
    is64 = blob[4] == 2
    big = blob[5] == 2
    e = ">" if big else "<"
    machine = struct.unpack_from(e + "H", blob, 18)[0]
    if is64:
        shoff, = struct.unpack_from(e + "Q", blob, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", blob, 0x3A)
    else:
        shoff, = struct.unpack_from(e + "I", blob, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", blob, 0x2E)
    headers = []
    for index in range(shnum):
        off = shoff + index * shentsize
        if is64:
            name, kind, flags, addr, offset, size, link, info, _align, entsize = struct.unpack_from(
                e + "IIQQQQIIQQ", blob, off)
        else:
            name, kind, flags, addr, offset, size, link, info, _align, entsize = struct.unpack_from(
                e + "IIIIIIIIII", blob, off)
        headers.append(dict(name=name, kind=kind, flags=flags, addr=addr, offset=offset, size=size, link=link,
                            info=info, entsize=entsize))
    strtab = headers[shstrndx]

    def cstr(table: dict, index: int) -> str:
        start = table["offset"] + index
        return blob[start:blob.index(b"\0", start)].decode()

    for header in headers:
        header["label"] = cstr(strtab, header["name"])
    image = Image(8 if is64 else 4, big)
    image.machine = machine
    for header in headers:
        if not header["flags"] & 2 or not header["size"] or DROP_SECTIONS.match(header["label"]):
            continue
        if header["kind"] == 8 and header["flags"] & 0x400:  # .tbss takes no address space in the image
            continue
        data = bytearray(header["size"]) if header["kind"] == 8 else bytearray(
            blob[header["offset"]:header["offset"] + header["size"]])
        flags = "r" + ("w" if header["flags"] & 1 else "") + ("x" if header["flags"] & 4 else "")
        image.sections.append(dict(name=header["label"], start=header["addr"], data=data, flags=flags))
    image.sections.sort(key=lambda s: s["start"])

    dynsym = next((h for h in headers if h["label"] == ".dynsym"), None)
    names: List[str] = []
    defined: List[bool] = []
    values: List[int] = []
    if dynsym is not None:
        dynstr = headers[dynsym["link"]]
        size = 24 if is64 else 16
        for index in range(dynsym["size"] // size):
            off = dynsym["offset"] + index * size
            if is64:
                name, _info, _other, shndx, value, _size = struct.unpack_from(e + "IBBHQQ", blob, off)
            else:
                name, value, _size, _info, _other, shndx = struct.unpack_from(e + "IIIBBH", blob, off)
            names.append(cstr(dynstr, name))
            defined.append(shndx != 0)
            values.append(value)

    kinds = relocation_kinds(machine)
    for header in headers:
        if header["kind"] not in (4, 9):  # SHT_RELA, SHT_REL
            continue
        rela = header["kind"] == 4
        size = (24 if rela else 16) if is64 else (12 if rela else 8)
        for index in range(header["size"] // size):
            off = header["offset"] + index * size
            if is64:
                if rela:
                    where, info, addend = struct.unpack_from(e + "QQq", blob, off)
                else:
                    (where, info), addend = struct.unpack_from(e + "QQ", blob, off), None
                sym, kind = info >> 32, info & 0xFFFFFFFF
            else:
                if rela:
                    where, info, addend = struct.unpack_from(e + "IIi", blob, off)
                else:
                    (where, info), addend = struct.unpack_from(e + "II", blob, off), None
                sym, kind = info >> 8, info & 0xFF
            if addend is None:
                addend = image.read_ptr(where)
            role = kinds.get(kind)
            if role == "relative":
                image.write_ptr(where, addend)
            elif role in ("absolute", "got", "plt"):
                name = names[sym] if sym < len(names) else ""
                if sym and not defined[sym]:
                    target = image.extern(name)
                    if role in ("got", "plt"):
                        image.symbols.append(dict(address=where, name=name, kind="import-slot"))
                    image.write_ptr(where, target + (addend if role == "absolute" else 0))
                elif sym:
                    image.write_ptr(where, values[sym] + (addend if role == "absolute" else 0))
    return image


def relocation_kinds(machine: int) -> Dict[int, str]:
    if machine == 62:  # x86-64
        return {1: "absolute", 8: "relative", 6: "got", 7: "plt"}
    if machine == 3:  # i386 (REL: the addend is in place)
        return {1: "absolute", 8: "relative", 6: "got", 7: "plt"}
    if machine == 183:  # AArch64
        return {257: "absolute", 1027: "relative", 1025: "got", 1026: "plt"}
    if machine == 22:  # s390x
        return {22: "absolute", 12: "relative", 10: "got", 11: "plt"}
    raise SystemExit(f"unsupported ELF machine {machine}")


# --------------------------------------------------------------------------- PE


def load_pe(blob: bytes) -> Image:
    pe = struct.unpack_from("<I", blob, 0x3C)[0]
    if blob[pe:pe + 4] != b"PE\0\0":
        raise SystemExit("not a PE file")
    machine, nsections = struct.unpack_from("<HH", blob, pe + 4)
    opt_size = struct.unpack_from("<H", blob, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", blob, opt)[0]
    is64 = magic == 0x20B
    image_base = struct.unpack_from("<Q" if is64 else "<I", blob, opt + (24 if is64 else 28))[0]
    dirs = opt + (112 if is64 else 96)
    import_rva = struct.unpack_from("<I", blob, dirs + 8)[0]
    image = Image(8 if is64 else 4, False)
    image.machine = machine
    image.image_base = image_base
    table = opt + opt_size
    raw_sections = []
    for index in range(nsections):
        off = table + index * 40
        name = blob[off:off + 8].rstrip(b"\0").decode(errors="replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", blob, off + 8)
        characteristics = struct.unpack_from("<I", blob, off + 36)[0]
        size = max(vsize, rawsize) if vsize == 0 else vsize
        data = bytearray(size)
        data[:min(size, rawsize)] = blob[rawptr:rawptr + min(size, rawsize)]
        raw_sections.append((name, vaddr, data, characteristics))
    for name, vaddr, data, characteristics in raw_sections:
        # mapped and readable, and not discardable (debug information)
        if not (characteristics & 0x40000000) or characteristics & 0x02000000 or DROP_SECTIONS.match(name):
            continue
        flags = "r" + ("w" if characteristics & 0x80000000 else "") + ("x" if characteristics & 0x20000000 else "")
        image.sections.append(dict(name=name, start=image_base + vaddr, data=data, flags=flags))
    image.sections.sort(key=lambda s: s["start"])

    def rva_bytes(rva: int, size: int) -> bytes:
        for _name, vaddr, data, _c in raw_sections:
            if vaddr <= rva < vaddr + len(data):
                return bytes(data[rva - vaddr:rva - vaddr + size])
        return b""

    def rva_cstr(rva: int) -> str:
        out = bytearray()
        while True:
            chunk = rva_bytes(rva + len(out), 1)
            if not chunk or chunk == b"\0":
                return out.decode(errors="replace")
            out += chunk

    pos = import_rva
    while import_rva:
        int_rva, _ts, _fw, dll_rva, iat_rva = struct.unpack("<IIIII", rva_bytes(pos, 20))
        if not dll_rva:
            break
        lookup = int_rva or iat_rva
        index = 0
        while True:
            entry_size = 8 if is64 else 4
            raw = rva_bytes(lookup + index * entry_size, entry_size)
            value = struct.unpack("<Q" if is64 else "<I", raw)[0]
            if not value:
                break
            ordinal = value >> (63 if is64 else 31)
            if not ordinal:
                name = rva_cstr((value & 0x7FFFFFFF) + 2)
                image.symbols.append(dict(address=image_base + iat_rva + index * entry_size, name=name,
                                          kind="import-slot", library=rva_cstr(dll_rva)))
            index += 1
        pos += 20
    return image


# --------------------------------------------------------------------------- main


def parse_symbols(path: str, image: Image) -> Dict[str, int]:
    truth: Dict[str, int] = {}
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) != 3:
                continue
            value, kind, name = parts
            if kind.upper() == "U" or name.startswith(".") or not TRUTH.search(name):
                continue
            truth[name] = int(value, 16)
    return truth


GETTER_WINDOW = 32


def getter_size(code: bytes) -> int:
    """Bytes of the x86 getter at the start of ``code`` up to and including its ``ret`` (0: not a getter).

    The shapes are those the Qt 6 Windows superclass getters compile to:
    ``lea``/``mov`` of the meta object (or ``xor eax, eax``) and ``ret``,
    optionally after ``endbr64`` and a frame-pointer prologue.
    """
    if code[:3] in (b"\x31\xc0\xc3", b"\x33\xc0\xc3"):         # xor eax, eax; ret
        return 3
    pos = 4 if code.startswith(b"\xf3\x0f\x1e\xfa") else 0    # endbr64
    frame = next((len(p) for p in (b"\x55\x48\x89\xe5", b"\x55\x89\xe5", b"\x55\x8b\xec") if code.startswith(p, pos)), 0)
    pos += frame
    if code[pos:pos + 1] == b"\x48" and code[pos + 1:pos + 3] in (b"\x8d\x05", b"\x8b\x05"):  # lea/mov rax, [rip+X]
        pos += 7
    elif code[pos:pos + 1] in (b"\xb8", b"\xa1"):              # mov eax, X / mov eax, [X]
        pos += 5
    elif code[pos:pos + 2] == b"\x8b\x05":                     # mov eax, [X] (ModRM form)
        pos += 6
    else:
        return 0
    tail = b"\x5d\xc3" if frame else b"\xc3"                   # (pop rbp;) ret
    return pos + len(tail) if code[pos:pos + len(tail)] == tail else 0


def zero_code(image: Image, truth: Dict[str, int], windows: bool) -> None:
    """Zero the executable sections, keeping only the superclass getters of a Windows build."""
    getters = []
    if windows:
        for name, addr in truth.items():
            # QMetaObject::staticMetaObject<...>() and QtPrivate::MetaObjectForType<...>::value getters
            # (the superclass links of Windows Qt 6 objects and gadgets)
            if "11QMetaObject16staticMetaObject" in name or "staticMetaObject@QMetaObject" in name or \
                    "MetaObjectForType" in name:
                getters.append(addr)
    for section in image.sections:
        if "x" not in section["flags"]:
            continue
        original = bytes(section["data"])
        section["data"][:] = bytes(len(section["data"]))
        for addr in getters:
            start = addr - section["start"]
            if not 0 <= start < len(original):
                continue
            code = original[start:start + GETTER_WINDOW]
            size = getter_size(code)
            if not size:
                print(f"note: unrecognized getter at {addr:#x} ({code[:16].hex()}), keeping {len(code)} bytes")
                size = len(code)
            section["data"][start:start + size] = original[start:start + size]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--symbols", required=True)
    parser.add_argument("--moc", required=True)
    parser.add_argument("--qt-version", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    with open(args.binary, "rb") as handle:
        blob = handle.read()
    windows = blob[:2] == b"MZ"
    image = load_pe(blob) if windows else load_elf(blob)
    truth = parse_symbols(args.symbols, image)
    zero_code(image, truth, windows)
    for name, addr in sorted(image.externs.items(), key=lambda item: item[1]):
        image.symbols.append(dict(address=addr, name=name, kind="external"))
    if image.externs:
        lo = min(image.externs.values())
        hi = max(image.externs.values()) + image.ptrsize
        image.sections.append(dict(name="extern", start=lo, data=bytearray(hi - lo), flags="r"))
    major_minor = ".".join(args.qt_version.split(".")[:2])
    fixture = {
        "qt_version": args.qt_version,
        "moc_revision": REVISIONS[major_minor],
        "target": args.target,
        "format": "PE" if blob[:2] == b"MZ" else "ELF",
        "ptrsize": image.ptrsize,
        "big_endian": image.big,
        "regions": [dict(name=s["name"], start=s["start"], flags=s["flags"],
                         data=base64.b64encode(bytes(s["data"])).decode()) for s in image.sections],
        "symbols": sorted(image.symbols, key=lambda s: (s["address"], s["name"])),
        "truth": dict(sorted(truth.items())),
    }
    payload = json.dumps(fixture, indent=0, sort_keys=True).encode()
    with gzip.GzipFile(args.out, "wb", mtime=0) as handle:
        handle.write(payload)
    print(f"{args.out}: {len(image.sections)} regions, {len(image.symbols)} symbols, {len(truth)} truth entries")


if __name__ == "__main__":
    main()
