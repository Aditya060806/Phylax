"""Corpus quality report: what we have, how well it lifts, and which features leak the chip.

The Chip-Blindness probe trains a classifier to predict the CHIP (not the label)
from each feature block. Folds are grouped by package, so the probe must
recognise the chip of software it has never seen. Accuracy near chance
(1 / number of chips) means that block is chip-neutral. Writes reports/week2_corpus.md.
"""
from __future__ import annotations

import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.multiclass import OneVsRestClassifier
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import MaxAbsScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phylax import dataset, features  # noqa: E402
from phylax.features import syscalls  # noqa: E402


def probe(X, targets, groups, seed=1337, balanced=False) -> float:
    labels = sorted(set(targets))
    y = np.array([labels.index(c) for c in targets])
    n_groups = len(set(groups))
    # scaled + liblinear: fast and stable on wide sparse matrices
    clf = make_pipeline(MaxAbsScaler(), OneVsRestClassifier(
        LogisticRegression(solver="liblinear", C=1.0, max_iter=500, random_state=seed)))
    pred = cross_val_predict(clf, X, y, groups=groups, cv=GroupKFold(n_splits=min(5, n_groups)))
    if balanced:
        return float(np.mean([(pred[y == k] == k).mean() for k in np.unique(y)]))
    return float((pred == y).mean())


def main() -> int:
    cfg = features.FeatureConfig()
    rows = [r for r in dataset.read_manifest(ROOT / "data/manifest.csv") if r.label == "benign"]
    Xp, Xr, kept = dataset.load_matrices(rows, cache=ROOT / ".cache", cfg=cfg)
    stats = dataset.lift_stats(kept, cache=ROOT / ".cache")
    chips = [r.chip for r in kept]
    groups = [r.package for r in kept]
    out = ["# Week 2: benign corpus report", ""]
    out += [f"{len(kept)} benign programs with features, across {len(set(chips))} chips and "
            f"{len(set(groups))} packages. Sources: " + ", ".join(sorted({r.source for r in kept})) + ".", ""]
    out += [dataset.summary(kept), ""]

    # ---- lifting quality per chip
    out += ["## Lifting quality", "", "| chip | median size (KB) | median instructions | undecodable bytes | dropped as data | MIPS16 / Thumb share | files with a syscall profile |",
            "|---|---|---|---|---|---|---|"]
    by = defaultdict(list)
    for r in kept:
        by[r.chip].append(r)
    nd = len(syscalls.names())
    for ch in sorted(by):
        rs = by[ch]
        st = [stats[r.sha256] for r in rs]
        code = max(1, sum(s["code_bytes"] for s in st))
        bad = sum(s["bad_bytes"] for s in st) / code
        dropped = sum(s["dropped_bytes"] for s in st) / code
        alt = sum(s["alt_mode_bytes"] for s in st) / code
        idx = [kept.index(r) for r in rs]
        has_sys = int((Xp[idx][:, : nd - 1].sum(axis=1) > 0).sum())
        out.append(f"| {ch} | {statistics.median(r.size for r in rs) / 1024:.0f} | "
                   f"{statistics.median(s['n_insn'] for s in st):.0f} | {bad:.2%} | {dropped:.1%} | {alt:.0%} | {has_sys}/{len(rs)} |")
    out.append("")

    # ---- instruction-mode check against independent truth
    mixed = [ch for ch in sorted(by) if ch in ("mips", "mipsel", "arm")]
    if mixed:
        out += ["## Instruction-mode check", "",
                "Each 512-byte window is lifted in one mode (MIPS32 or MIPS16; ARM or Thumb). Two independent "
                "truths check that choice: function symbols that record their mode, and the targets of "
                "mode-switching calls (`jalx`, `blx`), which always land in the other mode. "
                "Unlifted = the address fell in a window dropped as data.", "",
                "| chip | symbols: right mode | wrong mode | unlifted | switch calls: right | wrong | unlifted |",
                "|---|---|---|---|---|---|---|"]
        for ch in mixed:
            t = {k: sum(stats[r.sha256][k] for r in by[ch]) for k in dataset.MODE_CHECK}
            def pct(a, b):
                return f"{a} ({a / (a + b):.1%})" if a + b else "0"
            out.append(f"| {ch} | {pct(t['sym_agree'], t['sym_disagree'])} | {t['sym_disagree']} | {t['sym_unlifted']} | "
                       f"{pct(t['call_agree'], t['call_disagree'])} | {t['call_disagree']} | {t['call_unlifted']} |")
        out.append("")

    # ---- chip-blindness probe per feature block
    dn = len(features.dense_names(cfg))
    blocks = {
        "raw bytes (baseline)": Xr,
        "PHYLAX: all features": Xp,
        "PHYLAX: syscall profile": Xp[:, : len(syscalls.names())],
        "PHYLAX: string + shape dense": Xp[:, len(syscalls.names()): dn],
        "PHYLAX: P-code n-grams": Xp[:, dn: dn + cfg.pcode_dim],
        "PHYLAX: string tokens": Xp[:, dn + cfg.pcode_dim:],
    }
    chance = max(Counter(chips).values()) / len(chips)
    out += ["## Chip-Blindness probe", "",
            f"A classifier tries to name the chip from each block, tested on packages it never saw. "
            f"Chance (always guess the most common chip) = {chance:.1%}. Lower is better for PHYLAX.", "",
            "| feature block | chip guessed correctly |", "|---|---|"]
    for name, X in blocks.items():
        out.append(f"| {name} | {probe(X, chips, groups):.1%} |")
    out.append("")

    # ---- linkage probe: can a block tell static from dynamic programs?
    link = [r.linkage for r in kept]
    if len(set(link)) == 2:
        out += ["## Linkage probe", "",
                f"Same idea for linkage: {link.count('static')} static and {link.count('dynamic')} dynamic programs. "
                "Balanced accuracy, so 50% = cannot tell. IoT malware is almost always static, so a block "
                "that separates linkage well could let the detector learn 'static = malicious'.", "",
                "| feature block | static vs dynamic (balanced accuracy) |", "|---|---|"]
        for name, X in blocks.items():
            out.append(f"| {name} | {probe(X, link, groups, balanced=True):.1%} |")
        out.append("")
    text = "\n".join(out)
    (ROOT / "reports/week2_corpus.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
