"""Packer detection and UPX header repair, from bytes only.

Most IoT malware is compressed with UPX. Many families then damage the UPX
headers (replace the "UPX!" magic, zero the stored file size) so that
`upx -d` refuses to unpack them. A detector that sees only the compressed
bytes learns "packed", not "malicious". So PHYLAX:

  1. detects UPX, including tampered headers  -> `detect()`
  2. repairs the headers in memory            -> `repair_upx()`
  3. unpacks with `upx -d` OUTSIDE this package (scripts/unpack_upx.py),
     which only decompresses; the sample itself never runs.

UPX ELF layout used here (UPX 3.9x / 4.x):
  ELF header, program headers, then
  l_info  (12 bytes): checksum u32, magic "UPX!", lsize u16, version u8, format u8
  p_info  (12 bytes): progid u32, filesize u32, blocksize u32
  ... compressed blocks ...
  PackHeader near the end of the file: magic "UPX!", version u8, format u8,
  method u8, level u8, u_adler, c_adler, u_len, c_len, u_file_size (u32 each)

l_info and p_info use the target's byte order. The PackHeader uses little-endian
for formats < 128 and big-endian for formats >= 128 (big-endian targets).
Not yet checked against real tampered samples; tests use synthetic headers.
"""
from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass, field

MAGIC = b"UPX!"
TAIL = 128  # bytes at the end of the file searched for the PackHeader
INFO_SCAN = 512  # bytes after the program headers searched for l_info (UPX may put notes and padding first)


@dataclass
class PackInfo:
    packer: str = "none"          # "none" | "upx" | "upx-tampered" | "unknown"
    reasons: list[str] = field(default_factory=list)
    entropy: float = 0.0          # Shannon entropy (bits/byte) of the largest LOAD segment
    l_info: int | None = None     # file offset of l_info
    pack_header: int | None = None  # file offset of the PackHeader
    magic: bytes | None = None    # the magic actually found (b"UPX!" unless tampered)

    @property
    def packed(self) -> bool:
        return self.packer != "none"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _elf(raw: bytes):
    """(big_endian, bits, phoff, phentsize, phnum, shnum, loads) from the raw header."""
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        return None
    bits = 64 if raw[4] == 2 else 32
    e = ">" if raw[5] == 2 else "<"
    if bits == 32:
        phoff, = struct.unpack_from(e + "I", raw, 28)
        phentsize, phnum, _, shnum = struct.unpack_from(e + "HHHH", raw, 42)
    else:
        if len(raw) < 64:
            return None
        phoff, = struct.unpack_from(e + "Q", raw, 32)
        phentsize, phnum, _, shnum = struct.unpack_from(e + "HHHH", raw, 54)
    loads = []  # (file offset, file size)
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + phentsize > len(raw):
            break
        if bits == 32:
            p_type, p_offset, _, _, p_filesz = struct.unpack_from(e + "IIIII", raw, o)
        else:
            p_type, _, p_offset, _, _, p_filesz = struct.unpack_from(e + "IIQQQQ", raw, o)
        if p_type == 1:
            loads.append((p_offset, p_filesz))
    return e == ">", bits, phoff, phentsize, phnum, shnum, loads


def _find_l_info(raw: bytes, start: int) -> tuple[int, bytes] | None:
    """l_info sits right after the program headers (sometimes a little later).
    Returns (offset, magic). Accepts any magic: tampering replaces it."""
    for off in range(start, min(start + INFO_SCAN, len(raw) - 24), 4):
        if raw[off + 4: off + 8] == MAGIC:
            return off, MAGIC
    # tampered: the same 4 bytes recur in the PackHeader with matching version/format
    tail = raw[-TAIL:]
    for off in range(start, min(start + INFO_SCAN, len(raw) - 24), 4):
        magic, version, fmt = raw[off + 4: off + 8], raw[off + 10], raw[off + 11]
        if magic in (b"\0\0\0\0", b"\xff\xff\xff\xff") or not 11 <= version <= 14:
            continue
        for k in range(len(tail) - 6):
            if tail[k: k + 4] == magic and tail[k + 4] == version and tail[k + 5] == fmt:
                return off, magic
    return None


def _find_pack_header(raw: bytes, magic: bytes, version: int | None = None) -> int | None:
    base = max(0, len(raw) - TAIL)
    tail = raw[base:]
    k = tail.rfind(magic)
    while k >= 0:
        if version is None or (k + 4 < len(tail) and tail[k + 4] == version):
            return base + k
        k = tail.rfind(magic, 0, k)
    return None


def detect(raw: bytes) -> PackInfo:
    info = PackInfo()
    hdr = _elf(raw)
    if hdr is None:
        return info
    big, bits, phoff, phentsize, phnum, shnum, loads = hdr
    if loads:
        off, size = max(loads, key=lambda x: x[1])
        info.entropy = round(entropy(raw[off: off + size]), 3)

    li = _find_l_info(raw, phoff + phnum * phentsize)
    if li is not None:
        info.l_info, info.magic = li
        version = raw[info.l_info + 10]
        info.pack_header = _find_pack_header(raw, info.magic, version)
        if info.magic == MAGIC:
            info.packer = "upx"
            info.reasons.append("UPX l_info header after the program headers")
        else:
            info.packer = "upx-tampered"
            info.reasons.append(f"UPX headers with magic replaced by {info.magic!r}")
        p = info.l_info + 12
        if p + 12 <= len(raw):
            filesize, blocksize = struct.unpack_from((">" if big else "<") + "II", raw, p + 4)
            if filesize == 0 or blocksize == 0:
                info.packer = "upx-tampered"
                info.reasons.append("p_info file size / block size zeroed")
        return info

    if MAGIC in raw:
        info.packer = "upx"
        info.reasons.append("UPX! magic present (no standard l_info)")
        return info
    # no UPX structure: generic signs of a packer
    if shnum == 0 and len(loads) <= 3 and info.entropy > 7.2:
        info.packer = "unknown"
        info.reasons.append(f"no section headers, {len(loads)} LOAD segments, entropy {info.entropy}")
    return info


def repair_upx(raw: bytes, info: PackInfo | None = None) -> bytes | None:
    """Undo common UPX header tampering, in memory. Returns repaired bytes, or
    None if this isn't (tampered) UPX or the headers can't be located.

    * every copy of the replaced magic inside the UPX header areas -> "UPX!"
    * zeroed p_info file size / block size -> the PackHeader's u_file_size
    """
    info = info or detect(raw)
    if info.l_info is None or info.packer not in ("upx", "upx-tampered"):
        return None
    hdr = _elf(raw)
    big = hdr[0]
    out = bytearray(raw)
    if info.magic != MAGIC:
        out[info.l_info + 4: info.l_info + 8] = MAGIC
        base = max(0, len(out) - TAIL)
        k = out.find(info.magic, base)
        while k >= 0:
            out[k: k + 4] = MAGIC
            k = out.find(info.magic, k + 4)
    ph = info.pack_header
    if ph is None:
        ph = _find_pack_header(bytes(out), MAGIC, out[info.l_info + 10])
    p = info.l_info + 12
    e = ">" if big else "<"
    filesize, blocksize = struct.unpack_from(e + "II", out, p + 4)
    if (filesize == 0 or blocksize == 0) and ph is not None and ph + 32 <= len(out):
        fmt = out[ph + 5]
        u_file_size, = struct.unpack_from((">" if fmt >= 128 else "<") + "I", out, ph + 24)
        if u_file_size:
            struct.pack_into(e + "II", out, p + 4, filesize or u_file_size, blocksize or u_file_size)
    return bytes(out)
