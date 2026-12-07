"""Reviewer probe: does a synthetic truncated ELF reproduce the bytes-vs-list physical_size
difference seen on 30 malware files? Synthetic bytes only; nothing is executed."""
import sys
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import lief  # noqa: E402

from conftest import synthetic_elf64  # noqa: E402
from phylax.ingest import parse_elf  # noqa: E402

lief.logging.disable()
full = synthetic_elf64(2, 0x401000)
for cut in (0, 100, 600):
    raw = full[:len(full) - cut] if cut else full
    nb, nl = parse_elf(raw), lief.ELF.parse(list(raw))
    sb = [(str(s.type), s.physical_size) for s in nb.segments] if nb is not None else None
    sl = [(str(s.type), s.physical_size) for s in nl.segments] if nl is not None else None
    print(f"file {len(raw)} bytes (cut {cut}): bytes-parse {sb} | list-parse {sl}")
