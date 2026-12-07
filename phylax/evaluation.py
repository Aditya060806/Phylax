"""The PHYLAX evaluation harness: the seven generalisation tests, the raw-bytes
baseline, the block-selection ablation, chip-leak pruning and the clean-only
SELF-TEST mode.

Every number is produced the same way whether the corpus is clean-only or has
real malware in it. With no malicious rows in the manifest the harness runs in
SELF-TEST mode: it builds synthetic positive rows so the plumbing runs end to
end, and marks the whole report as plumbing, not a detection result. Add
organiser-approved malware to the manifest, run `phylax build`, then rerun the
same command and the identical code path yields real numbers.

Static analysis only: this module trains and scores on cached feature matrices.
It never runs, spawns or shells out (the no-run scan in tests/test_pipeline.py).
"""
from __future__ import annotations

import dataclasses
import json
import warnings
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

import numpy as np
from scipy import sparse
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.model_selection import (GroupKFold, GroupShuffleSplit,
                                     StratifiedGroupKFold, cross_val_predict)
from sklearn.multiclass import OneVsRestClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import MaxAbsScaler

from . import dataset
from .features import FeatureConfig, strings_consts
from .ingest import ingest
from .lift import lift_sample
from .model import ChipLeakPruner, PhylaxDetector, block_slices

ROOT = Path(__file__).resolve().parents[1]  # manifest paths are relative to the repo root
# Optional corpus token per string bucket, written by scripts/build_reason_vocab.py.
REASON_VOCAB = ROOT / ".cache" / "vocab" / dataset.FEATURE_VERSION / "string_tokens.json"

LEAD = ["sys", "str_dense", "str_tokens"]  # the chip-neutral lead blocks
SELF_TEST_SOURCE = "__SELF_TEST__"

# The fixed set of training ("core") architectures. Every other chip in the
# corpus -- sh4, m68k and sparc today, plus anything added later -- is
# "never-seen": held out of ALL training and every fold-based test, and judged
# only by the never-seen test on its own clean programs. This set is fixed by
# design, NOT derived from which chips happen to have benign rows; otherwise
# adding clean programs for an exotic chip would silently pull it into training
# and leave the never-seen test empty.
CORE_CHIPS = ("arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64")

# ----------------------------------------------------------------- metrics
def detection_at_fpr(y, scores, fpr: float = 0.01) -> float:
    """TPR (detection rate) at a target false-positive rate, by interpolation."""
    y = np.asarray(y)
    scores = np.asarray(scores, dtype=float)
    if np.unique(y).size < 2:
        return float("nan")
    f, t, _ = roc_curve(y, scores, drop_intermediate=False)
    return float(np.interp(fpr, f, t))


def auroc(y, scores) -> float:
    y = np.asarray(y)
    if np.unique(y).size < 2:
        return float("nan")
    return float(roc_auc_score(y, np.asarray(scores, dtype=float)))


def own_threshold_detection(y, scores, q: float = 0.99) -> float:
    """Share of positives scoring above the q-quantile of the SAME set's
    negatives: the never-seen test's detection at a threshold taken from the
    chip's own clean programs. NaN when either class is empty."""
    y = np.asarray(y)
    scores = np.asarray(scores, dtype=float)
    neg, pos = scores[y == 0], scores[y == 1]
    if neg.size == 0 or pos.size == 0:
        return float("nan")
    return float((pos > float(np.quantile(neg, q))).mean())


def bootstrap_ci(y, scores, metric_fn, n: int = 2000, seed: int = 1337, alpha: float = 0.05):
    """A 95% bootstrap CI for metric_fn, resampling with replacement stratified
    by label. Resamples that collapse to a single class are skipped."""
    y = np.asarray(y)
    scores = np.asarray(scores, dtype=float)
    pos = np.flatnonzero(y == 1)
    neg = np.flatnonzero(y == 0)
    if pos.size == 0 or neg.size == 0:
        return (float("nan"), float("nan"))
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n):
        idx = np.concatenate([rng.choice(pos, pos.size, replace=True),
                              rng.choice(neg, neg.size, replace=True)])
        ys = y[idx]
        if np.unique(ys).size < 2:
            continue
        v = metric_fn(ys, scores[idx])
        if not np.isnan(v):
            vals.append(v)
    if not vals:
        return (float("nan"), float("nan"))
    return (float(np.percentile(vals, 100 * alpha / 2)),
            float(np.percentile(vals, 100 * (1 - alpha / 2))))


# --------------------------------------------------------------- chip probe
def chip_probe(X, chips, groups, seed: int = 1337, balanced: bool = False) -> float:
    """Accuracy of naming the chip from X, tested on packages never seen in the
    fold. Mirrors scripts/corpus_report.py::probe. Lower is better (chip-blind)."""
    chips = list(chips)
    groups = list(groups)
    labels = sorted(set(chips))
    y = np.array([labels.index(c) for c in chips])
    n_groups = len(set(groups))
    if n_groups < 2 or np.unique(y).size < 2:
        return float("nan")
    clf = make_pipeline(MaxAbsScaler(), OneVsRestClassifier(
        LogisticRegression(solver="liblinear", C=1.0, max_iter=500, random_state=seed)))
    pred = cross_val_predict(clf, X, y, groups=groups, cv=GroupKFold(n_splits=min(5, n_groups)))
    if balanced:
        return float(np.mean([(pred[y == k] == k).mean() for k in np.unique(y)]))
    return float((pred == y).mean())


# --------------------------------------------------------------- row arrays
def _arrays(rows):
    y = np.array([1 if r.label == "malicious" else 0 for r in rows], dtype=int)
    chips = np.array([r.chip for r in rows], dtype=object)
    groups = np.array([r.package for r in rows], dtype=object)
    families = np.array([r.family for r in rows], dtype=object)
    packed = np.array([r.packed for r in rows], dtype=object)
    linkage = np.array([r.linkage for r in rows], dtype=object)
    collected = np.array([r.collected for r in rows], dtype=object)
    first_seen = np.array([getattr(r, "first_seen", "") or "" for r in rows], dtype=object)
    return y, chips, groups, families, packed, linkage, collected, first_seen


def _cols_for(cfg, names):
    sl = block_slices(cfg)
    cols = []
    for name in names:
        cols.extend(range(sl[name].start, sl[name].stop))
    return np.array(sorted(cols), dtype=int)


def _ordinal(s):
    try:
        return date.fromisoformat(s).toordinal()
    except Exception:
        return None


# ------------------------------------------------------------ split builders
# Each builder returns a list of (train_idx, test_idx) over the combined
# dataset. Pooling the out-of-fold test predictions then gives one score per
# row. They are group-disjoint on the axis each test is about: chip (loao),
# package (static-only, held-out-family, random-labels), packed state
# (packed-vs-unpacked) or collection date (train-old/test-new).
def _sgkf(y, groups, seed, n_splits=5):
    groups = np.asarray(groups, dtype=object)
    per_class = [len(set(groups[y == c])) for c in np.unique(y)]
    nsp = max(2, min(n_splits, min(per_class)))
    skf = StratifiedGroupKFold(n_splits=nsp, shuffle=True, random_state=seed)
    return list(skf.split(np.zeros(len(y)), y, groups))


def loao_folds(chips):
    """Leave one architecture out: train on every other chip, test on this one."""
    folds = []
    for c in sorted(set(chips)):
        folds.append((np.flatnonzero(chips != c), np.flatnonzero(chips == c)))
    return folds


def static_only_folds(y, groups, linkage, seed, n_splits=5):
    """Static malware against static benign, grouped by package. Both classes
    are static-linkage only, so linkage (static or dynamic) cannot separate
    them: a pass is not merely spotting static linkage."""
    sub = np.concatenate([np.flatnonzero((y == 0) & (linkage == "static")),
                          np.flatnonzero((y == 1) & (linkage == "static"))])
    return [(sub[tr], sub[te]) for tr, te in _sgkf(y[sub], groups[sub], seed, n_splits)]


def held_out_family_folds(y, groups, families, seed):
    """For each family: train with it absent, test its positives against a
    held-out slice of benign. Pool across families. Positives of other
    families that share a near-copy group with the held-out family never
    train, so no group sits on both sides."""
    fams = sorted(set(families[y == 1]) - {""})
    benign = np.flatnonzero(y == 0)
    bgroups = groups[benign]
    n_bg = len(set(bgroups))
    if not fams or n_bg < 2:
        return []
    nsp = max(2, min(len(fams), n_bg)) if len(fams) >= 2 else 2
    bfolds = list(GroupKFold(n_splits=nsp).split(benign, groups=bgroups))
    folds = []
    for i, fam in enumerate(fams):
        btr, bte = bfolds[i % len(bfolds)]
        test_pos = np.flatnonzero((y == 1) & (families == fam))
        held = set(groups[test_pos].tolist())
        cand = np.flatnonzero((y == 1) & (families != fam))
        train_pos = cand[np.array([g not in held for g in groups[cand]], dtype=bool)] if cand.size else cand
        train = np.concatenate([benign[btr], train_pos])
        test = np.concatenate([benign[bte], test_pos])
        folds.append((train, test))
    return folds


def _benign_halves(y, groups, seed, test_size=0.3):
    """A package-grouped split of the benign rows (train part, test part)."""
    benign = np.flatnonzero(y == 0)
    if len(set(groups[benign])) < 2:
        return None
    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    tr, te = next(gss.split(benign, groups=groups[benign]))
    return benign[tr], benign[te]


def train_old_test_new_folds(y, groups, families, first_seen, seed):
    """Malware split by when it first appeared in the wild, one family at a
    time: within each family the older near-copy groups train and the newer
    ones test. A single global median would be confounded with family (a feed
    often returns only a narrow range of dates per family), so each family is
    split at its OWN median instead. Benign software has no such date, so it is
    split by package. Near-copy groups never straddle the cut (a group goes
    wherever its earliest member falls); a family with fewer than two dated
    groups trains only, so a test side is never built from one un-splittable
    family."""
    halves = _benign_halves(y, groups, seed)
    pos = np.flatnonzero(y == 1)
    if halves is None or pos.size == 0:
        return []
    ords = np.array([_ordinal(s) if s else None for s in first_seen], dtype=object)
    earliest, fam_of = {}, {}
    for i in pos:
        g = groups[i]
        if ords[i] is not None and (g not in earliest or ords[i] < earliest[g]):
            earliest[g] = ords[i]
        if families[i] and g not in fam_of:
            fam_of[g] = families[i]
    old_groups, new_groups = set(), set()
    for fam in sorted(set(fam_of.values())):
        dated = sorted(g for g in fam_of if fam_of[g] == fam and g in earliest)
        if len(dated) < 2:
            old_groups.update(dated)
            continue
        med = float(np.median([earliest[g] for g in dated]))
        for g in dated:
            (old_groups if earliest[g] <= med else new_groups).add(g)
    old = np.array([i for i in pos if groups[i] in old_groups], dtype=int)
    new = np.array([i for i in pos if groups[i] in new_groups], dtype=int)
    if old.size == 0 or new.size == 0:
        return []
    return [(np.concatenate([halves[0], old]), np.concatenate([halves[1], new]))]


def packed_unpacked_folds(y, groups, packed, seed):
    """Train on unpacked malware, test on packed malware from OTHER groups (an
    unpacked twin of a test sample never sits in training). Benign is split by
    package and includes packed clean programs on both sides, so "packed" alone
    cannot score."""
    halves = _benign_halves(y, groups, seed)
    pos = np.flatnonzero(y == 1)
    if halves is None or pos.size == 0:
        return []
    pgroups = np.array(sorted(set(groups[pos])), dtype=object)
    if pgroups.size < 2:
        return []
    rng = np.random.default_rng(seed)
    test_groups = set(rng.choice(pgroups, size=max(1, pgroups.size // 2), replace=False).tolist())
    in_test = np.array([g in test_groups for g in groups], dtype=bool)
    train_pos = np.flatnonzero((y == 1) & (packed == "none") & ~in_test)
    test_pos = np.flatnonzero((y == 1) & (packed != "none") & in_test)
    if train_pos.size == 0 or test_pos.size == 0:
        return []
    return [(np.concatenate([halves[0], train_pos]), np.concatenate([halves[1], test_pos]))]


ISA_FAMILIES = {"mips": "mips", "mipsel": "mips", "x86": "x86", "x86_64": "x86",
                "arm": "arm", "armeb": "arm", "aarch64": "aarch64", "ppc": "ppc"}


def leave_isa_family_out_folds(chips):
    """Stricter than LOAO: hold out a whole instruction-set family (MIPS with
    MIPSel, x86 with x86-64), so no sibling of the test chip is in training."""
    fam = np.array([ISA_FAMILIES.get(c, c) for c in chips], dtype=object)
    return [(np.flatnonzero(fam != f), np.flatnonzero(fam == f)) for f in sorted(set(fam))]


def _core_split(chips):
    """The fixed core (training) chips actually present in `chips`, and the
    indices of the rows that belong to them. Every other chip is never-seen and
    excluded here, so it reaches neither training nor any fold-based test."""
    present = set(np.asarray(chips).tolist())
    core = [c for c in CORE_CHIPS if c in present]
    return core, np.flatnonzero(np.isin(chips, core))


def never_seen_split(y, chips, core):
    """Split for the never-seen test. Train on every core-chip row (benign and
    malware); test each never-seen chip against ITS OWN rows, so a chip's own
    clean programs are the negative set and the source of its 1%-false-alarm
    threshold. Returns (train_idx, test_idx) over the full dataset, where
    test_idx is every never-seen-chip row, or None when no never-seen chip has
    any data at all."""
    core_mask = np.isin(chips, list(core))
    test = np.flatnonzero(~core_mask)
    if test.size == 0:
        return None
    return np.flatnonzero(core_mask), test


def random_labels_folds(y, groups, seed, n_splits=5):
    """Seed-shuffled labels under package-grouped folds. A detector that leaks
    nothing scores at chance (AUROC CI straddling 0.5). Returns (folds, y_shuffled)."""
    rng = np.random.default_rng(seed)
    y_shuf = rng.permutation(y)
    return _sgkf(y_shuf, groups, seed, n_splits), y_shuf


# ----------------------------------------------------------- self-test data
_DATE_LO = date(2016, 1, 1)
_DATE_HI = date(2026, 1, 1)


def _spread_dates(n, seed):
    """n dates spread across 2016-01-01..2026-01-01 in a seeded random order
    (so the date carries no chip or ordering signal)."""
    span = (_DATE_HI - _DATE_LO).days
    base = [_DATE_LO + timedelta(days=int((r + 0.5) * span / n)) for r in range(n)]
    order = np.random.default_rng(seed).permutation(n)
    out = [None] * n
    for rank, idx in enumerate(order):
        out[idx] = base[rank]
    return out


def _with_pseudo_dates(rows, seed):
    """Copies of benign rows with deterministic in-memory `collected` dates, so
    the train-old/test-new split is populated in self-test mode."""
    dts = _spread_dates(len(rows), seed)
    return [dataclasses.replace(r, collected=dts[i].isoformat()) for i, r in enumerate(rows)]


def synthetic_self_test_set(Xp, Xr, benign_rows, cfg, seed: int = 1337):
    """Deterministic synthetic positives (~1:1 with benign, per chip) to exercise
    the harness. Each clones a benign row's vectors and adds a fixed seeded
    perturbation to a fixed seeded set of ~64 lead-block (and raw) columns, so
    positives are separable. Metadata spans every split dimension. Nothing is
    written to disk or the manifest."""
    rng = np.random.default_rng(seed)
    n = len(benign_rows)
    chips_cycle = sorted({r.chip for r in benign_rows})
    lead_cols = _cols_for(cfg, LEAD)
    pert = np.sort(rng.choice(lead_cols, size=min(64, lead_cols.size), replace=False))
    raw_pert = np.sort(rng.choice(Xr.shape[1], size=min(64, Xr.shape[1]), replace=False))
    dts = _spread_dates(n, seed + 1)
    fams, packs, links = ["synth-alpha", "synth-beta"], ["none", "upx"], ["static", "dynamic"]
    Pp, Pr, rows = [], [], []
    for i in range(n):
        src = int(rng.integers(0, n))
        xp = np.asarray(Xp[src].todense()).ravel()
        xr = np.asarray(Xr[src].todense()).ravel()
        mag = 3.0 + float(rng.normal(0.0, 0.3))
        xp[pert] = xp[pert] + mag
        xr[raw_pert] = xr[raw_pert] + mag
        Pp.append(sparse.csr_matrix(xp))
        Pr.append(sparse.csr_matrix(xr))
        chip = chips_cycle[i % len(chips_cycle)]
        rows.append(dataset.Row(
            sha256=f"{SELF_TEST_SOURCE}:{i:04d}", path=f"{SELF_TEST_SOURCE}/{chip}/{i:04d}.synthetic",
            chip=chip, label="malicious", source=SELF_TEST_SOURCE, package=f"{SELF_TEST_SOURCE}-pkg-{i:04d}",
            linkage=links[i % 2], stripped=True, size=4096, family=fams[i % 2], packed=packs[i % 2],
            endian="little", collected=dts[i].isoformat(), approval_ref=SELF_TEST_SOURCE,
            first_seen=dts[i].isoformat()))
    return sparse.vstack(Pp).tocsr(), sparse.vstack(Pr).tocsr(), rows


# --------------------------------------------------------- fold evaluation
def _pool_folds(X, folds, y_eval, chips, groups, *, cfg, seed, n_est=300,
                prune: bool = False, dropped: list | None = None):
    """Fit a detector per fold, score its held-out rows, and return pooled
    (y, score) plus the per-fold (y, score) pairs. Equal-per-chip weighting and
    sigmoid calibration are applied inside every PhylaxDetector.fit.

    With prune set, a chip-leak pruner is fitted on the fold's training benign
    only (benign as y_eval labels it), so no test row and no held-out chip
    shapes the feature set; a fold whose training benign holds fewer than two
    chips keeps every column. Each fold's dropped-column count is appended to
    `dropped` when given."""
    outs = []
    y_arr = np.asarray(y_eval)
    for tr, te in folds:
        Xtr, Xte = X[tr], X[te]
        if prune:
            ben = tr[y_arr[tr] == 0]
            n_drop = 0
            if ben.size and len(set(chips[ben].tolist())) >= 2:
                pr = ChipLeakPruner().fit(X[ben], chips[ben], seed=seed)
                Xtr, Xte = pr.transform(Xtr), pr.transform(Xte)
                n_drop = pr.n_dropped
            if dropped is not None:
                dropped.append(n_drop)
        det = PhylaxDetector(cfg=cfg, blocks=None, prune=False, seed=seed, n_estimators=n_est)
        det.fit(Xtr, y_eval[tr], chips[tr], groups[tr])
        outs.append((np.asarray(y_eval[te]), det.predict_proba(Xte)))
    if not outs:
        return np.array([]), np.array([]), outs
    return (np.concatenate([o[0] for o in outs]),
            np.concatenate([o[1] for o in outs]), outs)


def _metric_block(y, s, seed, n_boot=2000):
    """(detection@1%FPR, its CI, AUROC, its CI) for one pooled (y, score) set."""
    return (detection_at_fpr(y, s), bootstrap_ci(y, s, detection_at_fpr, n=n_boot, seed=seed),
            auroc(y, s), bootstrap_ci(y, s, auroc, n=n_boot, seed=seed))


def _mean_fold_detection(outs):
    vals = [detection_at_fpr(yo, so) for yo, so in outs]
    return float(np.nanmean(vals)) if vals else float("nan")


def _gain_ci(outs_x, outs_base, seed, n=2000, alpha=0.05):
    """Paired bootstrap CI of the mean-over-folds detection gain of outs_x over
    outs_base (same folds, same row order)."""
    rng = np.random.default_rng(seed)
    diffs = []
    for _ in range(n):
        dx, db, ok = [], [], True
        for (y_te, s_x), (_, s_b) in zip(outs_x, outs_base):
            pos, neg = np.flatnonzero(y_te == 1), np.flatnonzero(y_te == 0)
            if pos.size == 0 or neg.size == 0:
                ok = False
                break
            idx = np.concatenate([rng.choice(pos, pos.size, True), rng.choice(neg, neg.size, True)])
            dx.append(detection_at_fpr(y_te[idx], s_x[idx]))
            db.append(detection_at_fpr(y_te[idx], s_b[idx]))
        if ok:
            diffs.append(np.nanmean(dx) - np.nanmean(db))
    if not diffs:
        return (float("nan"), float("nan"))
    return float(np.percentile(diffs, 100 * alpha / 2)), float(np.percentile(diffs, 100 * (1 - alpha / 2)))


# ----------------------------------------------------------- block ablation
_CANDIDATES = {
    "lead": LEAD,
    "lead+shape": LEAD + ["shape"],
    "lead+pcode": LEAD + ["pcode"],
    "lead+shape+pcode": LEAD + ["shape", "pcode"],
}


def select_blocks(rows, Xp, cfg, seed, n_estimators=300, n_boot=2000):
    """Decide which feature blocks the detector leads with, by a leave-one-
    architecture-out ablation. shape and/or pcode are added only if they raise
    mean LOAO detection@1%FPR by >= 2 points with a gain CI that excludes zero;
    otherwise the chip-neutral lead blocks are kept. The ablation compares raw
    block signal (chip-leak pruning is applied later, to the chosen blocks).
    Returns (chosen_block_names, decision_text_lines)."""
    y, chips, groups, *_ = _arrays(rows)
    folds = loao_folds(chips)
    mean_det, outs = {}, {}
    for name, blocks in _CANDIDATES.items():
        _, _, o = _pool_folds(Xp[:, _cols_for(cfg, blocks)], folds, y, chips, groups,
                              cfg=cfg, seed=seed, n_est=n_estimators)
        outs[name], mean_det[name] = o, _mean_fold_detection(o)
    base = mean_det["lead"]
    lines = ["| block set | mean LOAO detection@1%FPR | gain vs lead | gain 95% CI | added? |",
             "|---|---|---|---|---|", f"| lead | {_pct(base)} | - | - | (baseline) |"]
    chosen, chosen_val = "lead", base
    for name in ("lead+shape", "lead+pcode", "lead+shape+pcode"):
        gain = mean_det[name] - base
        lo, hi = _gain_ci(outs[name], outs["lead"], seed, n=n_boot)
        added = (gain >= 0.02) and (lo > 0)
        lines.append(f"| {name} | {_pct(mean_det[name])} | {gain:+.1%} | [{lo:+.1%}, {hi:+.1%}] | "
                     f"{'yes' if added else 'no'} |")
        if added and mean_det[name] > chosen_val:
            chosen, chosen_val = name, mean_det[name]
    lines.append("")
    lines.append(f"Best-scoring set on these folds: {chosen}. The detector itself always uses the "
                 "pre-registered lead blocks (shape and P-code leak the chip; see the Week 3 probe).")
    return _CANDIDATES[chosen], lines


# ------------------------------------------------------------- formatting
def _m(x):
    return "n/a" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:.3f}"


def _pct(x):
    return "n/a" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:.1%}"


def _ci(ci):
    lo, hi = ci
    if np.isnan(lo) or np.isnan(hi):
        return "[n/a]"
    return f"[{lo:.3f}, {hi:.3f}]"


def _test_table(ph, bl, self_test):
    lines = []
    if self_test:
        lines.append("_SELF-TEST (synthetic positives) - plumbing only, not a real detection result._")
        lines.append("")
    lines += ["| model | detection@1%FPR [95% CI] | AUROC [95% CI] |", "|---|---|---|",
              f"| PHYLAX | {_m(ph[0])} {_ci(ph[1])} | {_m(ph[2])} {_ci(ph[3])} |",
              f"| raw-bytes baseline | {_m(bl[0])} {_ci(bl[1])} | {_m(bl[2])} {_ci(bl[3])} |", ""]
    return lines


# ----------------------------------------------------------------- banner
_BANNER = [
    "============================================================",
    "  SELF-TEST / PLUMBING ONLY -- NOT A REAL DETECTION RESULT",
    "============================================================",
    "The manifest has no malicious samples, so this run uses",
    "SYNTHETIC positive rows (source=" + SELF_TEST_SOURCE + ") to drive the",
    "harness end to end. Every number below is plumbing, not a",
    "measure of detection skill: the positive class is fabricated.",
    "Add organiser-approved malware to data/manifest.csv, run",
    "`phylax build`, then rerun the same command for real numbers.",
    "============================================================",
]


def run_harness(rows, Xp, Xr, *, cfg=None, out_path, seed=1337, n_estimators=300, n_boot=2000):
    """Run the seven tests over the manifest, write the Markdown report to
    out_path (UTF-8), and return a short stdout summary. When no malicious rows
    exist, run in SELF-TEST mode with synthetic positives and mark the report.

    n_estimators / n_boot keep the model and bootstrap at production size; tests
    pass smaller values so the plumbing runs quickly."""
    cfg = cfg or FeatureConfig()
    self_test = not any(r.label == "malicious" for r in rows)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return _run(rows, Xp, Xr, cfg, out_path, seed, self_test, n_estimators, n_boot)


def _run(rows, Xp, Xr, cfg, out_path, seed, self_test, n_estimators, n_boot):
    if self_test:
        print("[eval] self-test mode: building synthetic positives")
        Xp_pos, Xr_pos, pos_rows = synthetic_self_test_set(Xp, Xr, rows, cfg, seed)
        all_rows = _with_pseudo_dates(rows, seed) + pos_rows
        Xp_all = sparse.vstack([Xp, Xp_pos]).tocsr()
        Xr_all = sparse.vstack([Xr, Xr_pos]).tocsr()
    else:
        all_rows, Xp_all, Xr_all = list(rows), Xp.tocsr(), Xr.tocsr()

    # Core = the fixed training architectures (CORE_CHIPS), restricted to those
    # actually present. Every other chip in the corpus (sh4, m68k, sparc, ...) is
    # never-seen: held out of all training and every fold test below, and judged
    # only by the never-seen test on its own clean programs. The core set is fixed
    # by design, not "whichever chips have benign rows", so clean programs for an
    # exotic chip never pull it into training.
    full_rows, Xp_full, Xr_full = all_rows, Xp_all, Xr_all
    core, core_idx = _core_split(_arrays(full_rows)[1])
    all_rows = [full_rows[i] for i in core_idx]
    Xp_all, Xr_all = Xp_full[core_idx], Xr_full[core_idx]
    y, chips, groups, families, packed, linkage, collected, first_seen = _arrays(all_rows)

    # Blocks are fixed in advance (Week 3 decision: syscalls + strings lead,
    # because they barely reveal the chip). The ablation is reported, never used
    # to choose: choosing blocks on the same LOAO folds that are then reported
    # would flatter the result.
    print("[eval] block ablation (reported only; blocks are pre-registered)")
    _, ablation_lines = select_blocks(all_rows, Xp_all, cfg, seed, n_estimators, n_boot)
    chosen = LEAD
    chosen_cols = _cols_for(cfg, chosen)

    print("[eval] chip-leak pruning: fitted inside every fold on its training benign; "
          "one pruner fitted on all core benign for never-seen, chip-blindness and examples")
    benign_idx = np.flatnonzero(y == 0)
    pruner = ChipLeakPruner().fit(Xp_all[benign_idx][:, chosen_cols], chips[benign_idx], seed=seed)
    Xp_sel = Xp_all[:, chosen_cols]
    Xp_pruned = pruner.transform(Xp_sel)
    n_dropped = pruner.n_dropped
    fold_dropped = []

    def run_test(folds, y_eval):
        if not folds:
            return _NAN_BLOCK, _NAN_BLOCK, (np.array([]), np.array([]))
        py, ps, _ = _pool_folds(Xp_sel, folds, y_eval, chips, groups, cfg=cfg, seed=seed, n_est=n_estimators,
                                prune=True, dropped=fold_dropped)
        by, bs, _ = _pool_folds(Xr_all, folds, y_eval, chips, groups, cfg=cfg, seed=seed, n_est=n_estimators)
        return _metric_block(py, ps, seed, n_boot), _metric_block(by, bs, seed, n_boot), (py, ps)

    print("[eval] test 1/7: LOAO")
    ph_loao, bl_loao, (loao_y, loao_s) = run_test(loao_folds(chips), y)
    print("[eval] test 1b: leave-one-ISA-family-out")
    ph_isa, bl_isa, _ = run_test(leave_isa_family_out_folds(chips), y)
    print("[eval] test 2/7: static-only")
    ph_so, bl_so, _ = run_test(static_only_folds(y, groups, linkage, seed), y)
    print("[eval] test 3/7: held-out-family")
    ph_hf, bl_hf, _ = run_test(held_out_family_folds(y, groups, families, seed), y)
    print("[eval] test 4/7: train-old/test-new")
    ph_tn, bl_tn, _ = run_test(train_old_test_new_folds(y, groups, families, first_seen, seed), y)
    print("[eval] test 5/7: packed-vs-unpacked")
    ph_pu, bl_pu, _ = run_test(packed_unpacked_folds(y, groups, packed, seed), y)
    print("[eval] test 6/7: random-labels")
    rl_folds, y_shuf = random_labels_folds(y, groups, seed)
    ph_rl, bl_rl, _ = run_test(rl_folds, y_shuf)

    print("[eval] never-seen chips (trained on core chips only)")
    ns = _never_seen(full_rows, Xp_full, Xr_full, core, chosen_cols, pruner, cfg, seed, n_estimators,
                     n_boot=n_boot)

    print("[eval] test 7/7: chip-blindness probe")
    cb_chance, cb_blocks, cb_before, cb_after = _chip_blindness(
        Xp_all, Xr_all, all_rows, cfg, chosen_cols, pruner.keep_idx_, seed)

    print("[eval] calibration + example reasons")
    calib = _calibration(loao_y, loao_s)
    examples = _examples(Xp_pruned, y, chips, groups, all_rows, chosen_cols, pruner.keep_idx_, cfg, seed, n_estimators)

    print("[eval] writing report")
    lines = _report(all_rows, cfg, self_test, chosen, n_dropped, ablation_lines,
                    [("LOAO (leave-one-architecture-out vs raw bytes)", ph_loao, bl_loao,
                      "the headline: detection on a chip never seen in training."),
                     ("leave-one-ISA-family-out", ph_isa, bl_isa,
                      "stricter: MIPS and MIPSel held out together, x86 and x86-64 together, so no "
                      "sibling of the test chip is in training."),
                     ("static-only", ph_so, bl_so,
                      "static malware against static benign only, so linkage cannot separate them."),
                     ("held-out-family", ph_hf, bl_hf,
                      "each family tested with it absent from training: behaviour, not memorised families."),
                     ("train-old/test-new", ph_tn, bl_tn,
                      "malware split by when it first appeared in the wild (older trains, newer tests): "
                      "does it hold as malware evolves."),
                     ("packed-vs-unpacked", ph_pu, bl_pu,
                      "train on unpacked malware, test on packed malware from other near-copy groups, with "
                      "packed clean programs on both sides: packing alone must neither hide nor flag."),
                     ("random-labels", ph_rl, bl_rl,
                      "labels shuffled: a leak-free detector sits at chance (AUROC CI around 0.5).")],
                    cb_chance, cb_blocks, cb_before, cb_after, calib, examples, ns,
                    fold_dropped=fold_dropped)
    out_path = _as_path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return _summary(self_test, chosen, n_dropped, ph_loao, str(out_path), fold_dropped=fold_dropped)


# --------------------------------------------------- chip-blindness + prune
_NAN_BLOCK = (float("nan"), (float("nan"), float("nan")), float("nan"), (float("nan"), float("nan")))


def _as_path(p):
    return p if isinstance(p, Path) else Path(str(p))


def _chip_blindness(Xp_all, Xr_all, all_rows, cfg, chosen_cols, keep_idx, seed):
    """Per-block chip-guessing accuracy on benign (chance = most-common-chip
    share), plus the chosen blocks before vs after the chip-leak mask."""
    sl = block_slices(cfg)
    bidx = [i for i, r in enumerate(all_rows) if r.label == "benign"]
    chips = [all_rows[i].chip for i in bidx]
    groups = [all_rows[i].package for i in bidx]
    Xb, Xrb = Xp_all[bidx], Xr_all[bidx]
    chance = max(Counter(chips).values()) / len(chips)
    blocks = {
        "raw bytes (baseline)": Xrb,
        "syscall profile": Xb[:, sl["sys"].start:sl["sys"].stop],
        "string + shape dense": Xb[:, sl["str_dense"].start:sl["shape"].stop],
        "P-code n-grams": Xb[:, sl["pcode"].start:sl["pcode"].stop],
        "string tokens": Xb[:, sl["str_tokens"].start:sl["str_tokens"].stop],
    }
    per_block = {name: chip_probe(X, chips, groups, seed) for name, X in blocks.items()}
    sel = Xb[:, chosen_cols]
    before = chip_probe(sel, chips, groups, seed)
    after = chip_probe(sel[:, keep_idx], chips, groups, seed)
    return chance, per_block, before, after


def _never_seen(full_rows, Xp_full, Xr_full, core, chosen_cols, pruner, cfg, seed, n_est,
                n_boot=2000):
    """Per never-seen chip: detection on its OWN malware at a 1%-false-alarm
    threshold taken from its OWN benign, plus the realised false-alarm rate on
    that benign. The detector trains on the core chips only.

    Returns one record per never-seen chip that has any data. Each record is a
    dict: ``chip``, ``n_benign``, ``n_malware`` and a ``(detection, false_alarm)``
    tuple under ``"phylax"`` and ``"raw"``. ``detection`` is NaN when the chip
    has no malware yet; both are NaN when it has no clean programs of its own, so
    no per-chip threshold can be set. ``"phylax_ci"``/``"raw_ci"`` hold the
    detection's 95% bootstrap CI and ``"phylax_auroc"``/``"raw_auroc"`` an
    ``(auroc, ci)`` pair, resampling that chip's own rows stratified by label;
    NaN when the chip lacks either class."""
    y, chips, groups = _arrays(full_rows)[:3]
    split = never_seen_split(y, chips, core)
    if split is None:
        return []
    tr, te = split
    Xp = pruner.transform(Xp_full[:, chosen_cols])
    scores = {}
    for name, X in (("phylax", Xp), ("raw", Xr_full)):
        det = PhylaxDetector(cfg=cfg, blocks=None, prune=False, seed=seed, n_estimators=n_est)
        det.fit(X[tr], y[tr], chips[tr], groups[tr])
        scores[name] = det.predict_proba(X[te])
    y_te, chips_te = y[te], chips[te]
    out = []
    for chip in sorted(set(chips_te.tolist())):
        in_chip = chips_te == chip
        neg_mask = in_chip & (y_te == 0)
        pos_mask = in_chip & (y_te == 1)
        rec = {"chip": chip, "n_benign": int(neg_mask.sum()), "n_malware": int(pos_mask.sum())}
        for name in ("phylax", "raw"):
            neg, pos = scores[name][neg_mask], scores[name][pos_mask]
            if neg.size:
                thr = float(np.quantile(neg, 0.99))
                detection = float((pos > thr).mean()) if pos.size else float("nan")
                false_alarm = float((neg > thr).mean())
            else:
                detection = false_alarm = float("nan")
            rec[name] = (detection, false_alarm)
            if neg.size and pos.size:
                yc = y_te[in_chip]
                sc = scores[name][in_chip]
                rec[f"{name}_ci"] = bootstrap_ci(yc, sc, own_threshold_detection, n=n_boot, seed=seed)
                rec[f"{name}_auroc"] = (auroc(yc, sc), bootstrap_ci(yc, sc, auroc, n=n_boot, seed=seed))
            else:
                rec[f"{name}_ci"] = (float("nan"), float("nan"))
                rec[f"{name}_auroc"] = (float("nan"), (float("nan"), float("nan")))
        out.append(rec)
    return out


def _calibration(y, s, nbins=10):
    if len(y) == 0:
        return []
    edges = np.linspace(0.0, 1.0, nbins + 1)
    out = []
    for i in range(nbins):
        lo, hi = edges[i], edges[i + 1]
        m = (s >= lo) & (s <= hi if i == nbins - 1 else s < hi)
        if m.sum() == 0:
            continue
        out.append((lo, hi, int(m.sum()), float(np.asarray(y)[m].mean()), float(s[m].mean())))
    return out


def _examples(Xp_pruned, y, chips, groups, all_rows, chosen_cols, keep_idx, cfg, seed, n_est=300):
    """A fitted detector's top-5 plain-English reasons for a few rows. The
    detector trains on the already-pruned matrix; its column->feature map is
    restored so reasons name the original PHYLAX features."""
    det = PhylaxDetector(cfg=cfg, blocks=None, prune=False, seed=seed, n_estimators=n_est)
    det.fit(Xp_pruned, y, chips, groups)
    det.orig_index_ = np.asarray(chosen_cols)[keep_idx][det.used_]
    scores = det.predict_proba(Xp_pruned)
    pos = sorted((i for i in range(len(all_rows)) if y[i] == 1), key=lambda i: -scores[i])[:2]
    neg = sorted((i for i in range(len(all_rows)) if y[i] == 0), key=lambda i: scores[i])[:2]
    out = []
    vocab = _vocab_labels(cfg)
    for i in pos + neg:
        labels = _string_labels(all_rows[i], cfg)
        if vocab:  # the file's own tokens win; the corpus vocab only names what they leave unnamed
            labels = {**vocab, **(labels or {})}
        out.append((all_rows[i], float(scores[i]), det.reasons(Xp_pruned[i:i + 1], k=5, col_labels=labels)))
    return out


def _string_labels(row, cfg, n_tokens: int = 2):
    """{PHYLAX column -> phrase} naming each string-token column by the file's
    own most frequent token(s) in that bucket. Reads and lifts the file only
    (never runs it). None when the file cannot be read or lifted (synthetic
    self-test rows have fake paths), so reasons fall back to generic text."""
    try:
        sample = ingest(ROOT / row.path)
        lifted = lift_sample(sample)
        buckets = strings_consts.tokens_by_bucket(sample, lifted, cfg.string_dim)
    except Exception:
        return None
    start = block_slices(cfg)["str_tokens"].start
    labels = {}
    for b, counts in buckets.items():
        toks = [t for t, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n_tokens]]
        quoted = " or ".join(f'"{t}"' for t in toks)
        labels[start + b] = f"an embedded string such as {quoted}"
    return labels


def _vocab_labels(cfg) -> dict[int, str]:
    """{PHYLAX column -> phrase} from the corpus vocab (REASON_VOCAB), used only
    for string-token columns the scored file's own strings cannot name. Empty
    when the vocab is absent, unreadable or built for another string_dim."""
    try:
        vocab = json.loads(REASON_VOCAB.read_text(encoding="utf-8"))
        if vocab.get("string_dim") != cfg.string_dim:
            return {}
        start = block_slices(cfg)["str_tokens"].start
        return {start + int(b): f'a recurring embedded-string pattern (across the corpus, most often "{tok}")'
                for b, (tok, _) in vocab["buckets"].items()}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


# ----------------------------------------------------------------- report
def _report(all_rows, cfg, self_test, chosen, n_dropped, ablation_lines, tests,
            cb_chance, cb_blocks, cb_before, cb_after, calib, examples, never_seen=None,
            fold_dropped=None):
    L = ["# PHYLAX evaluation harness", ""]
    if self_test:
        L += ["```", *_BANNER, "```", ""]
    L += ["## Corpus", "", dataset.summary(all_rows), ""]

    L += ["## Model card", "",
          "- LightGBM detector: 300 trees, max depth 6, learning rate 0.05, seed 1337.",
          "- Equal weight per chip: every (chip, label) cell contributes equal total mass, so no "
          "architecture dominates and the benign:malicious imbalance is countered.",
          "- Sigmoid-calibrated probabilities, so a \"94%\" verdict means about 94%.",
          f"- Lead feature blocks: **{' + '.join(chosen)}** (chip-neutral by design).",
          *([f"- Chip-leak pruning (any single feature that predicts the chip more than noise would "
             "is dropped from the chosen blocks) is fitted inside every fold on that fold's training "
             "benign only, so no test row or held-out chip shapes the feature set: "
             f"**{min(fold_dropped)} to {max(fold_dropped)}** column(s) dropped over "
             f"{len(fold_dropped)} folds. The never-seen test, example reasons and chip-blindness probe "
             f"use one pruner fitted on all core-chip benign: **{n_dropped}** column(s) dropped."]
            if fold_dropped else
            [f"- Chip-leak pruning: **{n_dropped}** column(s) dropped from the chosen blocks "
             "(any single feature that predicts the chip more than noise would)."]),
          "- Raw-bytes baseline: the same detector on the 4096-dim raw-byte vector, with block "
          "selection and pruning switched off.", ""]
    if self_test:
        L += ["> SELF-TEST / PLUMBING ONLY: the positive class is synthetic. The numbers below exercise "
              "the harness; they are not a measure of detection skill.", ""]

    L += ["## Feature blocks (ablation, for information)", "",
          "The detector's blocks are fixed in advance: syscalls + strings, the two that barely reveal "
          "the chip. This leave-one-architecture-out ablation shows what shape and P-code would add; it "
          "is not used to choose, because choosing on the reported folds would flatter the result. "
          "'added?' marks a >= 2 point gain whose 95% CI excludes zero: a candidate for the next "
          "pre-registered version.", "", *ablation_lines, ""]

    for title, ph, bl, desc in tests:
        L += [f"## {title}", "", desc, ""] + _test_table(ph, bl, self_test)

    L += ["## Never-seen chips", "",
          "Trained only on the core chips (" + ", ".join(CORE_CHIPS) + "); tested on chips the model "
          "never trained on at all (e.g. SH4, m68k, SPARC). For each such chip that has its own clean "
          "programs, the 1%-false-alarm threshold is taken from THAT chip's own benign, so "
          "`detection@1%FPR` reads as: at a threshold where about 1% of this chip's clean programs "
          "alarm, what share of its malware is caught. The false-alarm column is the realised share of "
          "that chip's own benign above that threshold -- a real per-chip false-alarm rate on its own "
          "clean programs, not one borrowed from the core chips. CIs are 2000 bootstrap resamples of "
          "that chip's own benign and malware, stratified by label; with n clean programs the "
          "false-alarm rate moves in steps of 1/n.", ""]
    if self_test:
        L += ["_SELF-TEST (synthetic positives): the detection column is plumbing; the false-alarm "
              "column is measured on real benign programs._", ""]
    if not never_seen:
        L += ["_No never-seen-chip data in the manifest yet._", ""]
    else:
        L += ["| chip | benign | malware | PHYLAX detection@1%FPR | PHYLAX false-alarm "
              "| raw-bytes detection@1%FPR | raw-bytes false-alarm "
              "| PHYLAX detection 95% CI | PHYLAX AUROC [95% CI] "
              "| raw-bytes detection 95% CI | raw-bytes AUROC [95% CI] |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
        nan2 = (float("nan"), float("nan"))
        notes = []
        for rec in never_seen:
            pdet, pfar = rec["phylax"]
            rdet, rfar = rec["raw"]
            extra = []
            for name in ("phylax", "raw"):
                lo, hi = rec.get(f"{name}_ci", nan2)
                a, a_ci = rec.get(f"{name}_auroc", (float("nan"), nan2))
                extra.append(f"[{_pct(lo)}, {_pct(hi)}]")
                extra.append(f"{_m(a)} {_ci(a_ci)}")
            L.append(f"| {rec['chip']} | {rec['n_benign']} | {rec['n_malware']} | "
                     f"{_pct(pdet)} | {_pct(pfar)} | {_pct(rdet)} | {_pct(rfar)} | "
                     + " | ".join(extra) + " |")
            if rec["n_benign"] == 0:
                notes.append(f"- **{rec['chip']}**: no clean programs of its own in the corpus yet, so "
                             "no per-chip false-alarm threshold can be set; its detection and false-alarm "
                             "numbers are left unmeasured (n/a).")
            elif rec["n_malware"] == 0:
                notes.append(f"- **{rec['chip']}**: {rec['n_benign']} clean program(s) but no malware "
                             "imported yet, so the false-alarm rate on its own benign is measured while "
                             "detection stays n/a until samples arrive.")
        L.append("")
        if notes:
            L += notes + [""]

    L += ["## Calibration", ""]
    if self_test:
        L.append("_SELF-TEST (synthetic positives)._")
        L.append("")
    L += ["Reliability of the calibrated PHYLAX probability on pooled leave-one-architecture-out "
          "predictions: each bin's mean predicted probability against the observed positive rate.", "",
          "| predicted prob. | n | mean predicted | observed positive rate |", "|---|---|---|---|"]
    for lo, hi, n, obs, pred in calib:
        L.append(f"| {lo:.1f}-{hi:.1f} | {n} | {pred:.3f} | {obs:.3f} |")
    L.append("")

    L += ["## chip-blindness", ""]
    if self_test:
        L.append("_SELF-TEST (synthetic positives); the probe itself runs on the real benign corpus._")
        L.append("")
    L += [f"A classifier tries to name the chip from each block, tested on packages it never saw. "
          f"Chance (always guess the most common chip) = {_pct(cb_chance)}. Lower is better.", "",
          "| feature block | chip guessed correctly |", "|---|---|"]
    for name, acc in cb_blocks.items():
        L.append(f"| {name} | {_pct(acc)} |")
    L += ["", f"Chip-leak pruning on the chosen blocks ({' + '.join(chosen)}): "
          f"**{n_dropped}** column(s) dropped.", "",
          "| chosen blocks | chip guessed correctly |", "|---|---|",
          f"| before pruning | {_pct(cb_before)} |", f"| after pruning | {_pct(cb_after)} |", ""]

    L += ["## Example reasons", ""]
    if self_test:
        L.append("_SELF-TEST (synthetic positives)._")
        L.append("")
    L.append("Top-5 plain-English drivers from a fitted detector:")
    L.append("")
    for row, score, reasons in examples:
        L.append(f"- `{row.sha256}` ({row.chip}, {row.label}) P(malicious)={score:.3f}")
        for r in reasons:
            L.append(f"    - {r}")
    L.append("")
    return L


# ----------------------------------------------------------------- summary
def _summary(self_test, chosen, n_dropped, ph_loao, out_path, fold_dropped=None):
    """Console summary. The fold tests (LOAO included) prune inside every fold, so
    their per-fold range is printed apart from the all-core pruner's count."""
    lines = []
    if self_test:
        lines += _BANNER
    all_core = (f"{n_dropped} by the pruner fitted on all core-chip benign "
                "(never-seen, chip-blindness, examples)")
    dropped = (f"{min(fold_dropped)} to {max(fold_dropped)} per fold in the fold tests (LOAO included), "
               f"pruned on each fold's training benign; {all_core}" if fold_dropped else all_core)
    lines += [
        f"Report written to {out_path}",
        f"Chosen blocks: {' + '.join(chosen)}; chip-leak columns dropped: {dropped}",
        f"LOAO detection@1%FPR = {_m(ph_loao[0])} {_ci(ph_loao[1])}, "
        f"AUROC = {_m(ph_loao[2])} {_ci(ph_loao[3])}",
    ]
    if self_test:
        lines.append("(SELF-TEST plumbing: the positive class is synthetic, not a real detection result.)")
    return "\n".join(lines)

