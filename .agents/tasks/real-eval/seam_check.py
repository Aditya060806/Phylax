"""Seam check between FEAT-001 (fold builders) and FEAT-002 (regenerated
manifest): on the core-chip rows of data/manifest.csv, held_out_family_folds
and static_only_folds must give folds whose train and test groups are
disjoint, and static-only must use static rows only. Trains no model."""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from phylax import dataset, evaluation  # noqa: E402

SEED = 1337


def main() -> int:
    rows = dataset.read_manifest(ROOT / "data" / "manifest.csv")
    core = [r for r in rows if r.chip in evaluation.CORE_CHIPS]
    y, chips, groups, families, packed, linkage, collected, first_seen = evaluation._arrays(core)
    print(f"manifest rows {len(rows)}; core rows {len(core)} "
          f"(benign {int((y == 0).sum())}, malicious {int((y == 1).sum())})")
    print("core linkage x label:", dict(Counter(zip(linkage.tolist(), y.tolist()))))
    bad = 0

    mixed = sorted(g for g in set(groups.tolist()) if len(set(y[groups == g].tolist())) > 1)
    print(f"groups holding both labels: {len(mixed)} {mixed[:10]}")
    bad += len(mixed)

    def check(name, folds, static_only):
        nonlocal bad
        print(f"\n{name}: {len(folds)} folds")
        if not folds:
            print("  NO FOLDS")
            bad += 1
        seen_test = []
        for k, (tr, te) in enumerate(folds):
            tr, te = np.asarray(tr), np.asarray(te)
            shared = set(groups[tr].tolist()) & set(groups[te].tolist())
            overlap_rows = np.intersect1d(tr, te).size
            line = (f"  fold {k}: train {tr.size} (pos {int(y[tr].sum())}), "
                    f"test {te.size} (pos {int(y[te].sum())}), shared groups {len(shared)}, "
                    f"shared rows {overlap_rows}")
            if static_only:
                nonstatic = int((linkage[tr] != "static").sum() + (linkage[te] != "static").sum())
                line += f", non-static rows {nonstatic}"
                bad += nonstatic
            if name == "held_out_family":
                line += (f", test families {sorted(set(families[te][y[te] == 1].tolist()))}"
                         f", train families {sorted(set(families[tr][y[tr] == 1].tolist()))}")
            print(line)
            bad += len(shared) + overlap_rows
            if len(set(y[te].tolist())) < 2 or len(set(y[tr].tolist())) < 2:
                print("  ^ fold lacks a class")
                bad += 1
            seen_test.extend(te.tolist())
        dup = len(seen_test) - len(set(seen_test))
        if name == "static_only":
            expected = set(np.flatnonzero(linkage == "static").tolist())
            missing = expected - set(seen_test)
            print(f"  rows tested more than once {dup}; static rows never tested {len(missing)}")
            bad += dup + len(missing)
        else:
            pos_tested = set(i for i in seen_test if y[i] == 1)
            missing = set(np.flatnonzero((y == 1) & (families != "")).tolist()) - pos_tested
            print(f"  positives never tested {len(missing)}")
            bad += len(missing)

    check("static_only", evaluation.static_only_folds(y, groups, linkage, SEED), True)
    check("held_out_family", evaluation.held_out_family_folds(y, groups, families, SEED), False)
    print(f"\nproblems: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
