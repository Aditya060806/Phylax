"""What a UPX-packed ELF file reveals about how it was packed: its "recipe".

Read-only byte parsing shared by scripts/pack_benign.py (which copies each
packed malware file's recipe onto a clean program), scripts/upx_parity_check.py
and tests/test_packing.py. Nothing is executed.

The recipe (RECIPE) is how the file was packed and tampered with, as its
bytes show it:

  id_version       "$Id: UPX <version> Copyright (C) <years> ..." or "none"
  banner           "This file is packed with the UPX executable packer" present
  info_prefix      "$Info:" present (one modified build keeps it without the banner)
  lver, lfmt       l_info version and format bytes (13 = UPX 3.x, 14 = 4.x/5.x)
  ph_present       a PackHeader where phylax.packing.detect finds it (file end)
  ph_method/level  its compression method and level, or "none"
  magic            the 4 bytes at l_info + 4: "55505821" (UPX!) unless replaced
  p_info_zeroed    p_info file size or block size is 0

FIELDS adds the two values the separability check also compares: the
copyright years of the "$Id" string (they follow from the version) and
upx_count, how many b"UPX!" are left in the file (tampering decides part of
it, the packed program's layout the rest). fields() also says which of the
loader's other texts (TEXTS) the file carries; they belong to the loader
code of the UPX build, so they are reported, not edited.

fields() also returns details that are not part of the recipe but explain it:
the loader size and checksum stored in l_info (equal for files packed by the
same UPX release and method), a PackHeader found anywhere in the file, the
bytes appended after it, and whether the file is cut short (truncated).
"""
from __future__ import annotations

import re
import struct

from phylax import packing
from phylax.features.strings_consts import _STR, _TOKEN, ARCH_WORDS

ID = re.compile(rb"\$Id: UPX (\d+\.\d+) Copyright \(C\) (\d{4}-\d{4})[^$\n\x00]{0,60}\$")
INFO = re.compile(rb"\$Info:[^$\n\x00]{0,100}\$?")
BANNER = b"This file is packed with the UPX executable packer"
# The other texts UPX loaders carry (seen in the packed files of the corpus), by field name.
# Modified UPX builds and files cut short lack some or all of them.
TEXTS = {
    "prot_exec_text": re.compile(rb"PROT_EXEC\|PROT_WRITE failed\."),
    "proc_self_exe_text": re.compile(rb"/proc/self/exe"),
    "memfd_text": re.compile(rb"UPX-[0-9.]+ wants memfd_create\(\), or needs /dev/shm\(,O_TMPFILE,\)"),
}
STUB_TEXTS = [ID, INFO, *TEXTS.values()]
RECIPE = ("id_version", "banner", "info_prefix", "lver", "lfmt", "ph_present", "ph_method", "ph_level",
          "magic", "p_info_zeroed")
FIELDS = RECIPE + ("years", "upx_count")
PH_TAIL = 36  # a PackHeader (32 bytes) and 4 more bytes end every complete UPX ELF file


def pack_header_anywhere(raw: bytes, magic: bytes, lver: int, lfmt: int) -> int | None:
    """Offset of the last PackHeader-shaped run (magic, l_info version, l_info format)."""
    k = raw.rfind(magic + bytes([lver, lfmt]))
    return k if k >= 0 else None


def fields(raw: bytes) -> dict:
    info = packing.detect(raw)
    m = ID.search(raw)
    out = {
        "packer": info.packer, "size": len(raw),
        "id_version": m.group(1).decode() if m else "none",
        "years": m.group(2).decode() if m else "none",
        "banner": BANNER in raw,
        "info_prefix": b"$Info:" in raw,
        "upx_count": raw.count(packing.MAGIC),
        "lver": "none", "lfmt": "none", "lsize": None, "l_checksum": None, "l_info": None,
        "magic": "none", "p_info_zeroed": False, "p_filesize": None,
        "ph_present": info.pack_header is not None, "ph_method": "none", "ph_level": "none",
        "ph_offset": None, "ph_any_method": None, "ph_any_level": None, "u_file_size": None,
        "zero_tail": 0, "load_end": 0, "truncated": False,
        **{name: rx.search(raw) is not None for name, rx in TEXTS.items()},
    }
    hdr = packing._elf(raw)
    if hdr is None or info.l_info is None or info.l_info + 24 > len(raw):
        return out
    e = ">" if hdr[0] else "<"
    li = info.l_info
    chk, = struct.unpack_from(e + "I", raw, li)
    lsize, lver, lfmt = struct.unpack_from(e + "HBB", raw, li + 8)
    filesize, blocksize = struct.unpack_from(e + "II", raw, li + 16)
    out.update(l_info=li, l_checksum=chk, lsize=lsize, lver=lver, lfmt=lfmt, magic=info.magic.hex(),
               p_info_zeroed=filesize == 0 or blocksize == 0, p_filesize=filesize)
    if info.pack_header is not None:
        out["ph_method"], out["ph_level"] = raw[info.pack_header + 6], raw[info.pack_header + 7]
    ph = pack_header_anywhere(raw, info.magic, lver, lfmt)
    if ph is not None and ph + 32 <= len(raw):
        out["ph_offset"] = ph
        out["ph_any_method"], out["ph_any_level"] = raw[ph + 6], raw[ph + 7]
        out["u_file_size"], = struct.unpack_from((">" if lfmt >= 128 else "<") + "I", raw, ph + 24)
        rest = raw[ph + PH_TAIL:]
        if not out["ph_present"] and rest and not rest.strip(b"\0"):
            out["zero_tail"] = len(rest)
    out["load_end"] = max((o + s for o, s in hdr[6]), default=0)
    out["truncated"] = ph is None and out["load_end"] > len(raw)
    return out


def recipe(f: dict, keys: tuple = RECIPE) -> tuple:
    return tuple(f[k] for k in keys)


def stub_tokens(raw: bytes) -> set[str]:
    """String tokens of the UPX stub texts in the file, tokenised as the
    string features do (lower case, phylax.features.strings_consts._TOKEN)."""
    out = set()
    for rx in STUB_TEXTS:
        for m in rx.finditer(raw):
            s = m.group().decode("ascii", "replace")
            if not ARCH_WORDS.search(s):
                out.update(_TOKEN.findall(s.lower()))
    return out


def all_tokens(raw: bytes) -> set[str]:
    """Every string token the feature code could take from the file: printable
    runs, chip-revealing strings dropped, then _TOKEN (no symbol or code-range
    filtering, so this is a superset of what the features see)."""
    out = set()
    for m in _STR.finditer(raw):
        s = m.group().decode("ascii")
        if not s.startswith(".") and not ARCH_WORDS.search(s):
            out.update(_TOKEN.findall(s.lower()))
    return out
