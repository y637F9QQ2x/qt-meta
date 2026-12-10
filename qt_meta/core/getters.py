"""Decode the superclass getter functions of Qt 6 Windows builds.

On Windows Qt 6 defines ``QT_NO_DATA_RELOCATION``: a pointer to a variable
imported from a DLL is not a constant expression there, so the superclass
link of a meta object is ``{nullptr, &getter}`` instead of a direct pointer,
where ``getter`` is ``QMetaObject::staticMetaObject<Base::staticMetaObject>()``
and returns ``&Base::staticMetaObject``.  Compiled, the getter is one
instruction and a return:

* ``lea rax, [rip + X]`` / ``mov eax, X`` / ``adrp x0; add x0`` - X is the
  base's meta object in the same module (*direct*);
* ``mov rax, [rip + X]`` / ``mov eax, [X]`` / ``adrp x0; ldr x0`` - X is an
  import slot that holds the address of the base's meta object in another
  module (*load*);
* ``xor eax, eax`` / ``mov x0, #0`` - no meta object (*null*: a gadget whose
  base class has none; with identical-code folding many such getters share
  one ``return nullptr`` function).

Frame-pointer prologues, ``endbr64`` and a leading ``jmp`` thunk (incremental
linking) are accepted.  Anything else is not decoded (``None``); the adapter
can still ask Binary Ninja's IL for the return value.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional, Sequence

from .errors import ParseError
from .memory import MemoryImage

__all__ = ["DIRECT", "GetterTarget", "LOAD", "NULL", "decode_getter"]

DIRECT = "direct"
LOAD = "load"
NULL = "null"
_WINDOW = 32


@dataclass(frozen=True)
class GetterTarget:
    """The getter returns ``address`` (*direct*) or the pointer stored at ``address`` (*load*)."""

    kind: str
    address: int


def _null_x86(code: bytes) -> bool:
    return code[:3] in (bytes((0x33, 0xC0, 0xC3)), bytes((0x31, 0xC0, 0xC3)))      # xor eax, eax; ret


def _x86_64(code: bytes, pc: int) -> Optional[GetterTarget]:
    if _null_x86(code):
        return GetterTarget(NULL, 0)
    pos = 0
    if code[:4] == b"\xf3\x0f\x1e\xfa":            # endbr64
        pos = 4
    frame = code[pos:pos + 4] == b"\x55\x48\x89\xe5"  # push rbp; mov rbp, rsp
    if frame:
        pos += 4
    if len(code) < pos + 8 or code[pos] != 0x48 or code[pos + 1] not in (0x8D, 0x8B) or code[pos + 2] != 0x05:
        return None
    rel = struct.unpack_from("<i", code, pos + 3)[0]
    end = pos + 7
    tail = b"\x5d\xc3" if frame else b"\xc3"
    if code[end:end + len(tail)] != tail:
        return None
    return GetterTarget(DIRECT if code[pos + 1] == 0x8D else LOAD, pc + end + rel)


def _x86(code: bytes, pc: int) -> Optional[GetterTarget]:
    if _null_x86(code):
        return GetterTarget(NULL, 0)
    pos = 0
    frame = code[:3] in (b"\x55\x89\xe5", b"\x55\x8b\xec")  # push ebp; mov ebp, esp
    if frame:
        pos = 3
    tail = b"\x5d\xc3" if frame else b"\xc3"
    if len(code) >= pos + 5 and code[pos] in (0xB8, 0xA1):
        value = struct.unpack_from("<I", code, pos + 1)[0]
        if code[pos + 5:pos + 5 + len(tail)] == tail:
            return GetterTarget(DIRECT if code[pos] == 0xB8 else LOAD, value)
    if len(code) >= pos + 6 and code[pos:pos + 2] == b"\x8b\x05":   # mov eax, [moffs32] (ModRM form)
        value = struct.unpack_from("<I", code, pos + 2)[0]
        if code[pos + 6:pos + 6 + len(tail)] == tail:
            return GetterTarget(LOAD, value)
    return None


def _aarch64(code: bytes, pc: int) -> Optional[GetterTarget]:
    if len(code) < 8:
        return None
    words = struct.unpack_from(f"<{len(code) // 4}I", code)
    first = words[0]
    if first == 0xD2800000 and words[1] == 0xD65F03C0:          # mov x0, #0; ret
        return GetterTarget(NULL, 0)
    if first & 0x9F00001F == 0x10000000 and len(words) >= 2 and words[1] == 0xD65F03C0:   # adr x0; ret
        imm = ((first >> 5) & 0x7FFFF) << 2 | (first >> 29) & 3
        imm -= (imm & 0x100000) << 1
        return GetterTarget(DIRECT, pc + imm)
    if first & 0x9F00001F != 0x90000000 or len(words) < 3 or words[2] != 0xD65F03C0:   # adrp x0
        return None
    imm = ((first >> 5) & 0x7FFFF) << 2 | (first >> 29) & 3
    imm -= (imm & 0x100000) << 1
    page = (pc & ~0xFFF) + (imm << 12)
    second = words[1]
    if second & 0xFFC003FF == 0x91000000:      # add x0, x0, #imm12 (no shift)
        return GetterTarget(DIRECT, page + ((second >> 10) & 0xFFF))
    if second & 0xFFC003FF == 0xF9400000:      # ldr x0, [x0, #imm12 * 8]
        return GetterTarget(LOAD, page + ((second >> 10) & 0xFFF) * 8)
    return None


_DECODERS = {"x86_64": (_x86_64,), "x86": (_x86,), "aarch64": (_aarch64,)}


def _decoders(arch: Optional[str], ptrsize: int) -> Sequence:
    if arch is not None:
        name = arch.lower()
        if name in ("x86_64", "amd64", "x64"):
            return _DECODERS["x86_64"]
        if name in ("x86", "i386", "i686", "x86_32"):
            return _DECODERS["x86"]
        if name in ("aarch64", "arm64"):
            return _DECODERS["aarch64"]
        return ()
    return (_x86_64, _aarch64) if ptrsize == 8 else (_x86,)


def decode_getter(image: MemoryImage, address: int, arch: Optional[str] = None) -> Optional[GetterTarget]:
    """What the getter function at ``address`` returns (``None`` if its code is not recognized).

    ``arch`` is ``x86_64``, ``x86`` or ``aarch64`` (other names decode
    nothing); without it the pointer size picks the candidates.
    """
    decoders = _decoders(arch, image.ptrsize)
    x86 = any(decoder in (_x86_64, _x86) for decoder in decoders)
    for _hop in range(2):
        try:
            code = image.span(address, _WINDOW)
        except ParseError:
            return None
        for decoder in decoders:
            found = decoder(code, address)
            if found is not None:
                return found
        if not (x86 and code[:1] == b"\xe9" and len(code) >= 5):
            return None
        # jmp thunk (incremental linking)
        address = (address + 5 + struct.unpack_from("<i", code, 1)[0]) & ((1 << (8 * image.ptrsize)) - 1)
    return None
