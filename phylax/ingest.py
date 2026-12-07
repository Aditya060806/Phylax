"""Ingest: hash a file, parse it as ELF, identify its chip, quarantine it.

The sample is only ever read as bytes. A read-only copy named
<sha256>.bin.locked is kept in the quarantine folder so every result can be
traced back to an exact file, and so the original is never touched again.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

import lief

from .archs import ArchSpec, detect

lief.logging.disable()


@dataclass
class Sample:
    sha256: str
    path: Path
    size: int
    arch: ArchSpec
    bits: int
    big_endian: bool
    stripped: bool
    static: bool
    exec_sections: list[tuple[str, int, int]] = field(default_factory=list)  # name, vaddr, size
    binary: lief.ELF.Binary | None = field(default=None, repr=False)
    raw: bytes = field(default=b"", repr=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf(raw: bytes) -> lief.ELF.Binary | None:
    """Parse ELF bytes with LIEF; None when they are not a parseable ELF.

    LIEF 1.0 accepts the bytes object itself and copies it, so the Binary does not
    depend on the caller's buffer. The older list(raw) form built a Python list of
    about 8 bytes per file byte (267 MB for a 33 MB sample), and converting that
    list failed once with "bad cast" while memory was short. On complete files the
    two forms parse the same; on a file shorter than a segment's p_filesz, the bytes
    form reports the bytes present as that segment's size (the list form reported
    p_filesz)."""
    return lief.ELF.parse(raw)


def quarantine(raw: bytes, sha: str, qdir: str | os.PathLike) -> Path:
    """Store a read-only copy as <sha256>.bin.locked. Never executable."""
    qdir = Path(qdir)
    qdir.mkdir(parents=True, exist_ok=True)
    dst = qdir / f"{sha}.bin.locked"
    if not dst.exists():
        dst.write_bytes(raw)
        os.chmod(dst, stat.S_IREAD)
    return dst


def ingest(path: str | os.PathLike, qdir: str | os.PathLike | None = None) -> Sample:
    path = Path(path)
    raw = path.read_bytes()
    sha = sha256_bytes(raw)
    binary = parse_elf(raw)
    if binary is None:
        raise ValueError(f"{path.name}: not a parseable ELF file")
    spec = detect(binary)
    if qdir is not None:
        quarantine(raw, sha, qdir)

    exec_sections = []
    for sec in binary.sections:
        if sec.has(lief.ELF.Section.FLAGS.EXECINSTR) and sec.size > 0 and sec.type != lief.ELF.Section.TYPE.NOBITS:
            exec_sections.append((sec.name, sec.virtual_address, sec.size))
    if not exec_sections:  # section headers stripped: fall back to executable segments
        for seg in binary.segments:
            if seg.type == lief.ELF.Segment.TYPE.LOAD and seg.has(lief.ELF.Segment.FLAGS.X):
                exec_sections.append(("<segment>", seg.virtual_address, seg.physical_size))

    return Sample(
        sha256=sha,
        path=path,
        size=len(raw),
        arch=spec,
        bits=64 if binary.header.identity_class == lief.ELF.Header.CLASS.ELF64 else 32,
        big_endian=binary.header.identity_data == lief.ELF.Header.ELF_DATA.MSB,
        stripped=len(binary.symtab_symbols) == 0,
        static=not binary.has_interpreter,
        exec_sections=exec_sections,
        binary=binary,
        raw=raw,
    )
