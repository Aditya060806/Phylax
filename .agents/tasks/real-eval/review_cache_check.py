"""Reviewer helper: the 486 benign .npz still match benign_npz_sha256.txt (read-only)."""
import hashlib
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
listing = ROOT / ".agents" / "tasks" / "real-eval" / "benign_npz_sha256.txt"
cache = ROOT / ".cache" / "features" / "v8"
ok = bad = 0
for line in listing.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    h, name = line.split()
    p = cache / name
    if p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() == h:
        ok += 1
    else:
        bad += 1
        print("DIFF", name)
extra = sorted({p.name for p in cache.glob("*.npz")} - {ln.split()[1] for ln in listing.read_text(encoding="utf-8").splitlines() if ln.strip()})
print(f"checked={ok + bad} ok={ok} bad={bad}; npz in cache not in listing: {len(extra)}")
