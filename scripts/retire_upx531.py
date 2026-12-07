"""Retire the week-4 clean UPX copies, which were all packed with UPX 5.31.

    python -I scripts/retire_upx531.py

Week 4 packed every static clean program with UPX 5.31, a release that no
packed malware in the corpus uses. So "$Id: UPX 5.31", its 1996-2026
copyright, the UPX banner and the untampered headers told packed clean files
from packed malware on their own. This script takes those copies out of the
corpus; scripts/pack_benign.py replaces them with copies that mirror the
malware's own UPX recipes.

  1. snapshot data/manifest.csv to data/manifest.week4.bak.csv (once, if absent)
  2. check that the 516 malicious rows equal the snapshot
  3. move the 77 samples/benign/upx/** files to samples/benign/upx-5.31.retired/
     (kept, not deleted), after checking each one is its row's file and
     carries "$Id: UPX 5.31"
  4. drop exactly the 77 source == "upx-selfpacked" rows with
     dataset.read_manifest / write_manifest, then check the malicious rows again

File moves and the manifest only; nothing is executed. A second run finds
nothing left to retire and changes nothing.
"""
from __future__ import annotations

import hashlib
import shutil
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phylax import dataset  # noqa: E402

MANIFEST = ROOT / "data" / "manifest.csv"
SNAPSHOT = ROOT / "data" / "manifest.week4.bak.csv"
UPX_DIR = ROOT / "samples" / "benign" / "upx"
RETIRED = ROOT / "samples" / "benign" / "upx-5.31.retired"
SOURCE = "upx-selfpacked"
EXPECTED = 77
MALICIOUS = 516


def malicious(rows: list[dataset.Row]) -> list[dict]:
    return sorted((asdict(r) for r in rows if r.label == "malicious"), key=lambda d: d["sha256"])


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    if not SNAPSHOT.exists():
        shutil.copyfile(MANIFEST, SNAPSHOT)
        print(f"snapshot written: {SNAPSHOT.relative_to(ROOT)}")
    rows = dataset.read_manifest(MANIFEST)
    snap = malicious(dataset.read_manifest(SNAPSHOT))
    if len(snap) != MALICIOUS or malicious(rows) != snap:
        sys.exit(f"STOP: the malicious rows differ from {SNAPSHOT.name} "
                 f"({len(malicious(rows))} now, {len(snap)} in the snapshot); nothing changed")
    print(f"{MALICIOUS} malicious rows equal the snapshot")

    retire = [r for r in rows if r.source == SOURCE]
    if not retire:
        kept = sorted(p for p in RETIRED.rglob("*") if p.is_file()) if RETIRED.exists() else []
        print(f"nothing to retire: no {SOURCE} rows left; {len(kept)} files already under "
              f"{RETIRED.relative_to(ROOT)}")
        return 0
    problems = []
    if len(retire) != EXPECTED:
        problems.append(f"expected {EXPECTED} {SOURCE} rows, found {len(retire)}")
    moves = []
    for r in retire:
        src = ROOT / r.path
        if r.label != "benign" or not r.path.startswith("samples/benign/upx/"):
            problems.append(f"{r.path}: not a benign file under samples/benign/upx/")
            continue
        dst = RETIRED / src.relative_to(UPX_DIR)
        where = src if src.exists() else dst  # dst: moved by an interrupted earlier run
        if not where.exists():
            problems.append(f"{r.path}: file missing")
        elif sha256(where) != r.sha256:
            problems.append(f"{where.relative_to(ROOT)}: SHA256 differs from its manifest row")
        elif b"$Id: UPX 5.31" not in where.read_bytes():
            problems.append(f"{where.relative_to(ROOT)}: not packed by UPX 5.31")
        elif src.exists() and dst.exists():
            problems.append(f"{dst.relative_to(ROOT)} already exists")
        else:
            moves.append((src, dst))
    listed = {(ROOT / r.path).resolve() for r in retire}
    others = [p for p in UPX_DIR.rglob("*") if p.is_file() and p.resolve() not in listed]
    if others:
        problems += [f"{p.relative_to(ROOT)}: under samples/benign/upx/ but not a {SOURCE} row" for p in others]
    if problems:
        print("STOP, nothing changed:")
        for p in problems:
            print(f"  {p}")
        return 1

    for src, dst in moves:
        if src.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
    keep = [r for r in rows if r.source != SOURCE]
    dataset.write_manifest(MANIFEST, keep)
    after = dataset.read_manifest(MANIFEST)
    assert len(after) == len(rows) - len(retire), "manifest row count is off after the rewrite"
    assert malicious(after) == snap, "malicious rows changed during the rewrite"
    assert not any(r.source == SOURCE for r in after)
    assert all((RETIRED / (ROOT / r.path).relative_to(UPX_DIR)).exists() for r in retire)

    print(f"\nremoved set ({len(retire)} rows, files now under {RETIRED.relative_to(ROOT)}):")
    for r in sorted(retire, key=lambda r: (r.chip, r.path)):
        print(f"  {r.chip:8s} {r.path}  {r.sha256[:16]}")
    print("per chip: " + ", ".join(f"{c} {n}" for c, n in sorted(Counter(r.chip for r in retire).items())))
    print(f"manifest: {len(rows)} -> {len(after)} rows; {MALICIOUS} malicious rows unchanged")
    print(f"removed {len(retire)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
