"""Corpus vocabulary for naming hashed string-token reasons.  (read-only)
    python -I scripts/build_reason_vocab.py
Writes .cache/vocab/<FEATURE_VERSION>/string_tokens.json: for every string-token
bucket (the PHYLAX "string#<bucket>" columns), the corpus token that most often
fills it. phylax/evaluation.py uses it only for a string#<bucket> reason the
scored file's own strings cannot name (for example a bucket that is empty in
that file, or a file that cannot be read).

For each manifest row with a cached feature file, the file's printable strings
are tokenised as phylax/features/strings_consts.py does (symbol names and
chip-revealing strings dropped). Lifting is skipped, so strings inside code
bytes are not dropped here; to keep those out, a token counts for a file only
when its bucket is non-zero in that file's cached feature vector. The bucket's
name is the token found in the most files (ties: more occurrences, then
alphabetical). Every non-zero cached bucket must be covered by at least one
token; a bucket that is not means the cache and the file disagree, and the
script exits 1.

The vocabulary is derived from the samples, malware included, so it lives
under the gitignored .cache/. It never changes a feature vector. Files are only
read; nothing is executed.
"""
from __future__ import annotations
import json
import sys
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import numpy as np  # noqa: E402
from phylax import dataset  # noqa: E402
from phylax.features import FeatureConfig  # noqa: E402
from phylax.features.hashing import h  # noqa: E402
from phylax.features.strings_consts import _TOKEN, strings  # noqa: E402
from phylax.ingest import ingest  # noqa: E402
from phylax.model import block_slices  # noqa: E402
PREFIX = "s:"
OUT = ROOT / ".cache" / "vocab" / dataset.FEATURE_VERSION / "string_tokens.json"
def main() -> int:
    cfg = FeatureConfig()
    dim = cfg.string_dim
    start = block_slices(cfg)["str_tokens"].start
    rows = dataset.read_manifest(ROOT / "data" / "manifest.csv")
    files: Counter = Counter()   # (bucket, token) -> files carrying it
    occur: Counter = Counter()   # (bucket, token) -> total occurrences
    used = missing = 0
    uncovered: list[str] = []
    for i, r in enumerate(rows, 1):
        cached = dataset._cache_path(ROOT / ".cache", r.sha256)
        if not cached.exists():
            missing += 1
            continue
        cols = np.load(cached)["pc"]
        nonzero = {int(c) - start for c in cols if start <= c < start + dim}
        sample = ingest(ROOT / r.path)
        symbols = {s.name for s in sample.binary.symbols if s.name}
        per: Counter = Counter()
        for s in strings(sample.raw, exclude=symbols):
            for t in _TOKEN.findall(s.lower()):
                b = h(PREFIX + t, dim)
                if b in nonzero:
                    per[(b, t)] += 1
        del sample
        lost = nonzero - {b for b, _ in per}
        if lost:
            uncovered.append(f"{r.path}: {len(lost)} non-zero bucket(s) with no token")
        for k, n in per.items():
            files[k] += 1
            occur[k] += n
        used += 1
        if i % 100 == 0 or i == len(rows):
            print(f"  {i}/{len(rows)} rows read", flush=True)
    rank: dict[int, tuple[int, int, str]] = {}
    for (b, t), nf in files.items():
        key = (-nf, -occur[(b, t)], t)  # most files, then most occurrences, then alphabetical
        if b not in rank or key < rank[b]:
            rank[b] = key
    best = {b: (t, -nf) for b, (nf, _, t) in rank.items()}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "feature_version": dataset.FEATURE_VERSION,
        "string_dim": dim,
        "prefix": PREFIX,
        "rows_used": used,
        "buckets": {str(b): list(best[b]) for b in sorted(best)},
    }, indent=0) + "\n", encoding="utf-8")
    print(f"{used} rows read ({missing} without cached features skipped); "
          f"{len(best)} of {dim} buckets named -> {OUT.relative_to(ROOT)}")
    if uncovered:
        print(f"FAIL: {len(uncovered)} file(s) where the cache and the file disagree:")
        for u in uncovered[:20]:
            print(f"  {u}")
        return 1
    return 0
if __name__ == "__main__":
    sys.exit(main())
