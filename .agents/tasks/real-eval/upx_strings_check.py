"""Check of the orchestrator's UPX-version finding for reports/week4_results.md.

Read-only: for every packed manifest row (benign upx-selfpacked and malicious
packed originals), read the file's bytes and look for UPX's own strings: the
"$Id: UPX <version> Copyright (C) 1996-<year>" line and the "This file is packed
with the UPX executable packer" banner. Nothing is executed or written except
this script's own output file (upx_strings_check.out.txt next to it).
"""
from __future__ import annotations

import io
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from phylax import dataset  # noqa: E402
from phylax.features.strings_consts import ARCH_WORDS, _TOKEN  # noqa: E402

OUT = Path(__file__).with_name("upx_strings_check.out.txt")
ID = re.compile(rb"\$Id: UPX (\d+\.\d+)[^$]{0,80}\$")
YEARS = re.compile(rb"Copyright \(C\) (1996-\d{4})")
BANNER = b"This file is packed with the UPX executable packer"
buf = io.StringIO()


def p(*a):
    print(*a, file=buf)


rows = [r for r in dataset.read_manifest(ROOT / "data" / "manifest.csv") if r.packed != "none"]
p(f"packed manifest rows: {len(rows)} ({dict(Counter((r.label, r.packed) for r in rows))})")
example = {}
for label in ("benign", "malicious"):
    sub = [r for r in rows if r.label == label]
    versions, years, banner, no_id = Counter(), Counter(), 0, Counter()
    for r in sub:
        data = (ROOT / r.path).read_bytes()
        m = ID.search(data)
        y = YEARS.search(data)
        if m:
            versions[m.group(1).decode()] += 1
            example.setdefault((label, m.group(1).decode()), m.group(0).decode("ascii", "replace"))
        else:
            no_id[r.packed] += 1
        if y:
            years[y.group(1).decode()] += 1
        banner += BANNER in data
    p(f"\n{label}: {len(sub)} packed rows")
    p(f"  '$Id: UPX <v>' found in {sum(versions.values())}; versions {dict(sorted(versions.items()))}")
    p(f"  no '$Id: UPX' string: {sum(no_id.values())} (by packer {dict(no_id)})")
    p(f"  copyright years {dict(sorted(years.items()))}")
    p(f"  UPX banner present in {banner}")
p("\nexample $Id lines:")
for (label, v), s in sorted(example.items()):
    p(f"  {label:9s} {v}: {s}")
p("\nstring tokens the feature code would take from the UPX 5.31 line (same _TOKEN regex, after the ARCH_WORDS filter):")
line = example.get(("benign", "5.31"))
if line:
    p(f"  arch-word filter drops the whole string: {bool(ARCH_WORDS.search(line))}")
    p(f"  tokens: {_TOKEN.findall(line.lower())}")
p(f"  banner tokens: {_TOKEN.findall(BANNER.decode().lower())}")

# Feature level: is the hashed string-token column of each token non-zero in the
# cached PHYLAX row? (np.load only reads the .npz; a column can also be hit by
# another token that hashes to the same bucket.)
import numpy as np  # noqa: E402

from phylax.features import FeatureConfig  # noqa: E402
from phylax.features.hashing import h  # noqa: E402
from phylax.model import block_slices  # noqa: E402

cfg = FeatureConfig()
start = block_slices(cfg)["str_tokens"].start
allrows = dataset.read_manifest(ROOT / "data" / "manifest.csv")
cache = ROOT / ".cache" / "features" / dataset.FEATURE_VERSION
cols = {}
for r in allrows:
    z = np.load(cache / f"{r.sha256}.npz")
    cols[r.sha256] = set(z["pc"].tolist())
groups = {
    "packed benign (upx-selfpacked)": [r for r in allrows if r.label == "benign" and r.packed != "none"],
    "other benign": [r for r in allrows if r.label == "benign" and r.packed == "none"],
    "packed malware originals": [r for r in allrows if r.label == "malicious" and r.packed != "none"],
    "other malware rows": [r for r in allrows if r.label == "malicious" and r.packed == "none"],
}
p(f"\ncached PHYLAX rows ({cache.relative_to(ROOT)}): rows whose string-token column for the token is non-zero")
for tok in ("5.31", "1996-2026", "1996-2025", "upx", "packer"):
    col = start + h("s:" + tok, cfg.string_dim)
    parts = [f"{name} {sum(col in cols[r.sha256] for r in rs)}/{len(rs)}" for name, rs in groups.items()]
    p(f"  '{tok}' (column {col}): " + "; ".join(parts))
OUT.write_text(buf.getvalue(), encoding="utf-8")
print(buf.getvalue())
