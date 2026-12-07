"""Information for the write-up (plan item 14a): manifest rows whose cached features lifted no
instruction. Reads only the cached .npz stats; no sample file is opened."""
from collections import Counter
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from phylax import dataset  # noqa: E402

rows = dataset.read_manifest(ROOT / "data" / "manifest.csv")
st = dataset.lift_stats(rows, cache=ROOT / ".cache")
print("rows with lift stats:", len(st), "of", len(rows))
z = [r for r in rows if st[r.sha256]["n_insn"] == 0]
print("rows lifting 0 instructions:", len(z), dict(Counter(r.label for r in z)))
print("  by (label, family, packed):", sorted(Counter((r.label, r.family, r.packed) for r in z).items()))
print("  by chip:", sorted(Counter(r.chip for r in z).items()))
