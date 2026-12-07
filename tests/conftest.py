import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "samples" / "benign_bin"
ARCHS = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64"]


@pytest.fixture(scope="session")
def bins():
    missing = [a for a in ARCHS if not (BIN / f"syscall_probe-{a}.elf").exists()]
    if missing:
        pytest.skip(f"benign builds missing ({missing}); run scripts/build_benign.ps1")
    return BIN


def synthetic_elf64(e_type: int, entry: int, machine: int = 62, flags_1: int | None = None,
                    interp: bool = False) -> bytes:
    """A minimal little-endian ELF64 (x86_64 unless `machine` says otherwise) without
    section headers: PT_INTERP when asked, one PT_LOAD over the whole file, and a
    PT_DYNAMIC holding DT_FLAGS_1 = flags_1 and DT_NULL when flags_1 is given.
    e_type: 1 REL, 2 EXEC, 3 DYN. The body is low-entropy filler, so it never
    looks packed."""
    def phdr(p_type, p_flags, off, size, align):
        return struct.pack("<IIQQQQQQ", p_type, p_flags, off, off, off, size, size, align)

    nph = 1 + interp + (flags_1 is not None)
    start = 64 + 56 * nph
    body, before, after = bytearray(), [], []
    if interp:
        path = b"/lib/ld-musl-x86_64.so.1\x00"
        before.append(phdr(3, 4, start + len(body), len(path), 1))
        body += path
    if flags_1 is not None:
        body += bytes(-len(body) % 8)
        dyn = struct.pack("<qQqQ", 0x6FFFFFFB, flags_1, 0, 0)  # DT_FLAGS_1, DT_NULL
        after.append(phdr(2, 6, start + len(body), len(dyn), 8))
        body += dyn
    body += bytes([0x48, 0x31, 0xC0, 0x90]) * 256  # xor rax, rax; nop
    total = start + len(body)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01".ljust(16, b"\x00"), e_type, machine, 1,
                       entry, 64, 0, 0, 64, 56, nph, 64, 0, 0)
    return ehdr + b"".join(before) + phdr(1, 5, 0, total, 0x1000) + b"".join(after) + bytes(body)
