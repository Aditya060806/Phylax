"""Throwaway probe of LIEF 1.0 API details used by FEAT-002 (benign/synthetic files only)."""
import struct
import sys
from pathlib import Path

import lief

lief.logging.disable()
ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")

T = lief.ELF.Header.FILE_TYPE
print("FILE_TYPE CORE:", repr(T.CORE), str(T.CORE), getattr(T.CORE, "name", "<no name>"))
print("ARCH.PPC64 str:", str(lief.ELF.ARCH.PPC64))

raw = (ROOT / "samples/benign_bin/syscall_probe-x86_64.elf").read_bytes()
b = lief.ELF.parse(raw)
print("file_type", b.header.file_type, "entry", hex(b.entrypoint), "interp", b.has_interpreter)
s = b.sections[1]
print("section", s.name, type(s.flags), s.flags, s.type, type(s.content))
seg = b.segments[0]
print("segment", seg.type, type(seg.flags), seg.flags, seg.file_offset, seg.physical_size, seg.virtual_size)
print("symtab", len(b.symtab_symbols), "dyn", len(b.dynamic_symbols), "symbols", len(list(b.symbols)))
sym = b.symtab_symbols[1] if len(b.symtab_symbols) > 1 else None
if sym is not None:
    print("sym", sym.name, sym.value, sym.size, sym.type, sym.shndx, sym.other)
print("imported", len(b.imported_functions), "exported", len(b.exported_functions))
print("dyn entries", len(b.dynamic_entries))
print("FLAGS_1", b.get(lief.ELF.DynamicEntry.TAG.FLAGS_1), "has DYNAMIC", b.has(lief.ELF.Segment.TYPE.DYNAMIC))
text = b.get_section(".text")
print(".text", text.file_offset, text.size, text.virtual_address)
c = b.get_content_from_virtual_address(text.virtual_address, 16)
print("content type", type(c), bytes(c)[:8])


def elf64(e_type, entry, machine=62, dyn_flags1=None, interp=False):
    phs, blobs = [], []
    data_off = 64 + 56 * 3
    body = bytearray()
    if interp:
        s = b"/lib/ld-musl-x86_64.so.1\x00"
        phs.append((3, 4, data_off + len(body), len(s)))
        body += s
    if dyn_flags1 is not None:
        while len(body) % 8:
            body += b"\x00"
        d = struct.pack("<qQqQ", 0x6FFFFFFB, dyn_flags1, 0, 0)
        phs.append((2, 6, data_off + len(body), len(d)))
        body += d
    body += bytes(range(256)) * 2
    total = data_off + len(body)
    ph = b""
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    ph += load
    for t, fl, off, n in phs:
        ph += struct.pack("<IIQQQQQQ", t, fl, off, off, off, n, n, 8)
    nph = 1 + len(phs)
    ph = ph.ljust(56 * 3, b"\x00")
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9), e_type, machine, 1, entry,
                       64, 0, 0, 64, 56, nph, 64, 0, 0)
    return ehdr + ph + bytes(body)


for name, kw in [("exec", dict(e_type=2, entry=0x1000)), ("pie", dict(e_type=3, entry=0x1000, dyn_flags1=0x08000000)),
                 ("lib", dict(e_type=3, entry=0, dyn_flags1=1)), ("nodyn", dict(e_type=3, entry=0x1000)),
                 ("rel", dict(e_type=1, entry=0)), ("interp", dict(e_type=3, entry=0x1000, interp=True)),
                 ("ppc64", dict(e_type=2, entry=0x1000, machine=21))]:
    x = lief.ELF.parse(elf64(**kw))
    if x is None:
        print(name, "-> None")
        continue
    f1 = x.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)
    print(name, x.header.file_type, x.header.machine_type, "interp", x.has_interpreter, "dyn", x.has(lief.ELF.Segment.TYPE.DYNAMIC),
          "flags1", None if f1 is None else hex(f1.value), "entry", hex(x.entrypoint), "nseg", len(x.segments))
sys.exit(0)
