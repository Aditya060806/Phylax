"""Week-1 gate: does normalised P-code recognise the same function across chips?

For every pair of chips (A, B) and every function f that exists in both,
rank all candidate functions in B by similarity to f in A. Top-1 accuracy
is the share of functions whose true twin ranks first. Chance is 1/N.

Uses only our own benign builds (samples/benign_bin), with symbols kept.
"""
from __future__ import annotations

import itertools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phylax.ingest import ingest  # noqa: E402
from phylax import rosetta  # noqa: E402

ARCHS = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64"]
REPS = {"raw byte 2-grams": rosetta.vec_raw, "P-code opcodes": rosetta.vec_opcodes, "PHYLAX n-grams": rosetta.vec_phylax}


def main(program: str = "syscall_probe") -> None:
    bins = {a: ingest(ROOT / f"samples/benign_bin/{program}-{a}.elf") for a in ARCHS}
    common = sorted(set.intersection(*(set(rosetta.functions(s)) for s in bins.values())))
    print(f"{len(common)} functions present on all {len(ARCHS)} chips; chance = {1 / len(common):.1%}\n")
    vecs = {r: {a: {f: fn(s, f) for f in common} for a, s in bins.items()} for r, fn in REPS.items()}

    print(f"{'pair':16s}" + "".join(f"{r:>20s}" for r in REPS))
    totals = {r: [] for r in REPS}
    for a, b in itertools.permutations(ARCHS, 2):
        if a > b:
            continue
        row = []
        for r in REPS:
            hits = 0
            for f in common:
                sims = {g: rosetta.cosine(vecs[r][a][f], vecs[r][b][g]) for g in common}
                hits += max(sims, key=sims.get) == f
            acc = hits / len(common)
            totals[r].append(acc)
            row.append(acc)
        print(f"{a + '-' + b:16s}" + "".join(f"{x:>20.1%}" for x in row))
    print(f"{'MEAN':16s}" + "".join(f"{sum(v) / len(v):>20.1%}" for v in totals.values()))


if __name__ == "__main__":
    main(*sys.argv[1:])
