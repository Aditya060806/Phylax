"""Registry of supported processor architectures.

Each entry tells the pipeline how to lift the chip's machine code into P-code
and how that chip asks the kernel for a system call. Everything chip-specific
lives here, so the rest of the pipeline stays chip-neutral.
"""
from __future__ import annotations

from dataclasses import dataclass

import lief


@dataclass(frozen=True)
class ArchSpec:
    name: str                       # short, human name shown in the UI
    language: str                   # pypcode / Ghidra SLEIGH language id
    step: int                       # bytes to skip over undecodable data
    syscall_abi: str | None         # key into data/syscalls.json
    syscall_reg: str | None         # register holding the syscall number
    syscall_mnemonics: tuple[str, ...]
    zero_regs: tuple[str, ...] = () # registers that always read as zero
    # (mnemonic, operand substring) for indirect calls that enter the kernel,
    # e.g. i386 libcs calling the vsyscall gate through GS:[0x10]
    indirect_syscalls: tuple[tuple[str, str], ...] = ()
    # Instruction-set modes the same chip can mix, as (language or None for the
    # main language, context variable or None, value, instruction step); the
    # first is the main mode. MIPS16e and ARM Thumb are common in firmware,
    # chosen per function by the compiler to save space. MIPS32 is lifted with
    # the plain MIPS language, which has no 16-bit mode that could switch on.
    modes: tuple[tuple[str | None, str | None, int, int], ...] = ()


ARCHS: dict[str, ArchSpec] = {
    "arm":    ArchSpec("arm",    "ARM:LE:32:v7",          4, "arm",      "r7",  ("svc", "swi"),
                       modes=((None, "TMode", 0, 4), (None, "TMode", 1, 2))),
    "armeb":  ArchSpec("armeb",  "ARM:BE:32:v7",          4, "arm",      "r7",  ("svc", "swi"),
                       modes=((None, "TMode", 0, 4), (None, "TMode", 1, 2))),
    "aarch64": ArchSpec("aarch64", "AARCH64:LE:64:v8A",   4, "generic",  "x8",  ("svc",)),
    "mips":   ArchSpec("mips",   "MIPS:BE:32:default",    4, "mips_o32", "v0",  ("syscall",), ("zero",),
                       modes=((None, None, 0, 4), ("MIPS:BE:32:16e", "ISA_MODE", 1, 2))),
    "mipsel": ArchSpec("mipsel", "MIPS:LE:32:default",    4, "mips_o32", "v0",  ("syscall",), ("zero",),
                       modes=((None, None, 0, 4), ("MIPS:LE:32:16e", "ISA_MODE", 1, 2))),
    "ppc":    ArchSpec("ppc",    "PowerPC:BE:32:4xx",     4, "ppc32",    "r0",  ("sc",)),
    "x86":    ArchSpec("x86",    "x86:LE:32:default",     1, "i386",     "EAX", ("int",),
                       indirect_syscalls=(("call", "gs:[0x10]"),)),
    "x86_64": ArchSpec("x86_64", "x86:LE:64:default",     1, "x86_64",   "RAX", ("syscall",)),
    "sh4":    ArchSpec("sh4",    "SuperH4:LE:32:default", 2, "sh4",      "r3",  ("trapa",)),
    "m68k":   ArchSpec("m68k",   "68000:BE:32:default",   2, "m68k",     "D0",  ("trap",)),
    "sparc":  ArchSpec("sparc",  "sparc:BE:32:default",   4, "sparc32",  "g1",  ("ta",)),
}

_A = lief.ELF.ARCH


def detect(binary: lief.ELF.Binary) -> ArchSpec:
    """Map an ELF header to an ArchSpec. Raises ValueError if unsupported."""
    machine = binary.header.machine_type
    big = binary.header.identity_data == lief.ELF.Header.ELF_DATA.MSB
    is64 = binary.header.identity_class == lief.ELF.Header.CLASS.ELF64
    if machine == _A.ARM:
        return ARCHS["armeb" if big else "arm"]
    if machine == _A.AARCH64:
        return ARCHS["aarch64"]
    if machine == _A.MIPS:
        return ARCHS["mips" if big else "mipsel"]
    if machine == _A.PPC:
        return ARCHS["ppc"]
    if machine == _A.I386:
        return ARCHS["x86"]
    if machine == _A.X86_64:
        return ARCHS["x86_64"]
    if machine == _A.SH:
        return ARCHS["sh4"]
    if machine == _A.M68K:
        return ARCHS["m68k"]
    if machine in (_A.SPARC, getattr(_A, "SPARC32PLUS", _A.SPARC)):
        return ARCHS["sparc"]
    raise ValueError(f"unsupported architecture: {machine} ({'64' if is64 else '32'}-bit)")
