"""Explain 384 groups (regenerated import, 464 samples) vs plan decision 5's 386 (468 first-import
originals, including the 4 ET_REL files). Recomputes the import's content digests from the locked
files (twin bytes when the import unpacked the sample, else the raw file) plus the 4 ET_REL files
from the first import, then clusters 464 and 468 samples. Bytes only; nothing is executed.
"""
from __future__ import annotations

import csv
import hashlib
import sys
from pathlib import Path

RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))


def main() -> int:
    import import_bazaar
    from phylax import neardup

    out = ROOT / "samples" / "malicious" / "bazaar_elf"
    files = {}
    for p in out.rglob("*.bin.locked"):
        raw = p.read_bytes()
        files[hashlib.sha256(raw).hexdigest()] = raw
    with (out / "import_log.csv").open(newline="", encoding="utf-8") as f:
        log = list(csv.DictReader(f))
    with (ROOT / "samples" / "malicious" / "bazaar" / "provenance.csv").open(newline="", encoding="utf-8") as f:
        tlsh = {r["sha256"]: r["tlsh"] for r in csv.DictReader(f)}
    imported = [r for r in log if r["status"] == "imported"]
    digests = []
    for r in imported:
        content = files[r["unpacked_sha256"]] if r["unpacked_sha256"] else files[r["sha256"]]
        digests.append(neardup.digest(content) or tlsh[r["sha256"]] or "")
    groups = import_bazaar.group_names(digests)
    same = all(g == r["group"] for g, r in zip(groups, imported))
    print(f"464 samples: {len(set(groups))} groups; identical to import_log.csv groups: {same}")
    rel = [r for r in log if r["reason"].startswith("relocatable")]
    bak = ROOT / "samples" / "malicious" / "bazaar_elf.first-import.bak"
    rel_d = []
    for r in rel:
        (p,) = list(bak.rglob(f"*__{r['sha256']}.bin.locked"))
        rel_d.append(neardup.digest(p.read_bytes()) or tlsh[r["sha256"]] or "")
    both = neardup.cluster(digests + rel_d, import_bazaar.GROUP_DISTANCE)
    rel_groups = both[len(digests):]
    print(f"468 samples (+ the 4 ET_REL): {len(set(both))} groups; ET_REL cluster ids {rel_groups}, "
          f"shared with an imported sample: {bool(set(rel_groups) & set(both[:len(digests)]))}")
    D = neardup.distances(rel_d + digests)
    print("ET_REL distances among themselves:", D[:4, :4].tolist())
    print("ET_REL min distance to any imported sample:", D[:4, 4:].min(axis=1).tolist())
    return 0


if __name__ == "__main__":
    sys.exit(main())
