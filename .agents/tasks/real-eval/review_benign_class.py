"""Reviewer helper (read-only): does the static-PIE rule change the class of any benign file?

Parses every ELF under samples/benign*/ from bytes (never executes anything) and compares the
baseline rule (ET_EXEC or PT_INTERP) with dataset.non_program_reason.
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
sys.path.insert(0, str(ROOT))

import lief  # noqa: E402

from phylax import dataset  # noqa: E402
from phylax.ingest import parse_elf  # noqa: E402

lief.logging.disable()


def main() -> int:
    manifest = {r.path for r in dataset.read_manifest(ROOT / "data" / "manifest.csv")}
    flips, counts, unparsed = [], Counter(), 0
    for top in sorted(ROOT.joinpath("samples").glob("benign*")):
        for p in sorted(top.rglob("*")):
            if not p.is_file():
                continue
            with p.open("rb") as f:
                if f.read(4) != b"\x7fELF":
                    continue
            b = parse_elf(p.read_bytes())
            if b is None:
                unparsed += 1
                continue
            old = b.header.file_type == lief.ELF.Header.FILE_TYPE.EXEC or b.has_interpreter
            new = dataset.non_program_reason(b) is None
            counts[(old, new)] += 1
            if old != new:
                flips.append(f"{p.relative_to(ROOT)} old={old} new={new} reason={dataset.non_program_reason(b)}")
            del b
    print(f"benign ELF files by (old rule is program, new rule is program): {dict(counts)}; unparseable {unparsed}")
    print(f"class flips: {len(flips)}")
    for f in flips:
        print("  ", f)
    rel = {str(p.relative_to(ROOT)).replace('\\', '/') for p in []}
    del rel
    return 0


if __name__ == "__main__":
    sys.exit(main())
