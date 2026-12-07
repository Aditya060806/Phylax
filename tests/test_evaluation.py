import numpy as np
import pytest
from scipy import sparse

from phylax import evaluation
from phylax.dataset import Row
from phylax.features import FeatureConfig, phylax_dim
from phylax.model import ChipLeakPruner

from conftest import ARCHS

TINY = FeatureConfig(pcode_dim=4, string_dim=4, raw_dim=4)


# (1) detection@1%FPR equals the known TPR at a 1% false-positive rate
def test_detection_at_fpr_known_value():
    y = np.array([0] * 100 + [1] * 100)
    # 1 of 100 negatives scores 0.5 (so FPR hits exactly 1% at that threshold);
    # 90 of 100 positives clear it -> detection is 0.90 at 1% FPR.
    s = np.array([0.0] * 99 + [0.5] + [1.0] * 90 + [0.0] * 10, dtype=float)
    assert evaluation.detection_at_fpr(y, s, 0.01) == pytest.approx(0.90, abs=1e-9)


# (2) a bootstrap CI brackets the point estimate
def test_bootstrap_ci_brackets_point():
    rng = np.random.default_rng(0)
    y = np.array([0] * 60 + [1] * 60)
    s = np.concatenate([rng.normal(0.0, 1.0, 60), rng.normal(1.3, 1.0, 60)])
    point = evaluation.auroc(y, s)
    lo, hi = evaluation.bootstrap_ci(y, s, evaluation.auroc, n=500, seed=1337)
    assert lo <= point <= hi
    assert 0.0 <= lo <= hi <= 1.0

def _builder_arrays():
    """28 rows: 14 benign (packages b0/b1 shared across 7 chips, static) and 14
    malicious (unique packages, alternating family/packed/linkage)."""
    chip, group, lab, fam, pk, link = [], [], [], [], [], []
    for c in ARCHS:
        for p in ("b0", "b1"):
            chip.append(c); group.append(p); lab.append(0); fam.append("")
            pk.append("none"); link.append("static")
    for i, c in enumerate(ARCHS * 2):
        chip.append(c); group.append(f"m{i:02d}"); lab.append(1)
        fam.append("synth-alpha" if i % 2 else "synth-beta")
        pk.append("upx" if i % 2 else "none"); link.append("static" if i % 2 else "dynamic")
    n = len(lab)
    y = np.array(lab, int)
    # distinct, interleaved dates so the median split is non-trivial
    base = np.datetime64("2016-01-01")
    collected = np.array([str(base + np.timedelta64(i * 40, "D")) for i in range(n)], dtype=object)
    return (y, np.array(chip, object), np.array(group, object), np.array(fam, object),
            np.array(pk, object), np.array(link, object), collected)


# (3) every split builder is group-disjoint on the axis it is about
def test_split_builders_group_disjoint():
    y, chips, groups, families, packed, linkage, collected = _builder_arrays()

    for tr, te in evaluation.loao_folds(chips):
        assert set(tr).isdisjoint(set(te))
        assert set(chips[tr]).isdisjoint(set(chips[te]))

    def pkg_disjoint(folds):
        assert folds
        for tr, te in folds:
            assert set(tr).isdisjoint(set(te))
            assert set(groups[tr]).isdisjoint(set(groups[te]))

    pkg_disjoint(evaluation.static_only_folds(y, groups, linkage, 1337))
    pkg_disjoint(evaluation.held_out_family_folds(y, groups, families, 1337))
    pkg_disjoint(evaluation.packed_unpacked_folds(y, groups, packed, 1337))
    rl_folds, y_shuf = evaluation.random_labels_folds(y, groups, 1337)
    pkg_disjoint(rl_folds)
    assert set(y_shuf.tolist()) == {0, 1}

    # time split: malware by first_seen, family by family, all group-disjoint
    (tr, te), = evaluation.train_old_test_new_folds(y, groups, families, collected, 1337)
    pkg_disjoint([(tr, te)])


def test_train_old_test_new_is_family_stratified():
    """Each family is split at its own date median, so both families land on
    both sides and the split is monotonic WITHIN a family, not globally."""
    y, chips, groups, families, packed, linkage, collected = _builder_arrays()
    (tr, te), = evaluation.train_old_test_new_folds(y, groups, families, collected, 1337)
    assert set(groups[tr]).isdisjoint(set(groups[te]))
    mtr, mte = tr[y[tr] == 1], te[y[te] == 1]
    assert {"synth-alpha", "synth-beta"} <= set(families[mtr])   # mix of families on both sides
    assert {"synth-alpha", "synth-beta"} <= set(families[mte])
    ords = np.array([evaluation._ordinal(s) for s in collected])
    for fam in ("synth-alpha", "synth-beta"):
        ftr, fte = mtr[families[mtr] == fam], mte[families[mte] == fam]
        assert ftr.size and fte.size
        assert ords[ftr].max() <= ords[fte].min()   # per-family monotonic


def test_packed_twins_never_straddle_the_split():
    """An unpacked twin shares its packed sample's group: it must not train while the packed one tests."""
    y = np.array([0] * 8 + [1] * 8)
    groups = np.array([f"b{i % 4}" for i in range(8)] + [f"g{i // 2}" for i in range(8)], object)
    packed = np.array(["none", "upx"] * 4 + ["upx", "none"] * 4, object)   # benign packed too
    (tr, te), = evaluation.packed_unpacked_folds(y, groups, packed, 1337)
    assert set(groups[tr]).isdisjoint(set(groups[te]))
    assert all(packed[i] == "none" for i in tr if y[i] == 1)
    assert all(packed[i] != "none" for i in te if y[i] == 1)


def test_isa_family_folds_hold_out_siblings_together():
    chips = np.array(["mips", "mipsel", "x86", "x86_64", "arm", "ppc", "aarch64"], object)
    for tr, te in evaluation.leave_isa_family_out_folds(chips):
        held = set(chips[te])
        assert not ({"mips", "mipsel"} & held and {"mips", "mipsel"} & set(chips[tr]))
        assert not ({"x86", "x86_64"} & held and {"x86", "x86_64"} & set(chips[tr]))


def test_never_seen_chips_are_never_trained_on():
    # arm/mips are core; sh4 is never-seen with its OWN benign and malware
    chips = np.array(["arm"] * 4 + ["mips"] * 4 + ["sh4"] * 4, object)
    y = np.array([0, 0, 1, 1] * 3)
    tr, te = evaluation.never_seen_split(y, chips, ["arm", "mips"])
    # trained on core chips only; the never-seen chip is absent from training
    assert set(chips[tr]) == {"arm", "mips"}
    assert "sh4" not in set(chips[tr])
    # tested only on the never-seen chip, against ITS OWN benign and malware, so
    # no core benign leaks into the negative set / the 1%-FPR threshold source
    assert set(chips[te]) == {"sh4"}
    assert (y[te] == 0).sum() == 2 and (y[te] == 1).sum() == 2
    assert not np.isin(chips[te], ["arm", "mips"]).any()


def _tiny_benign(packages, archs=ARCHS):
    """Benign rows + tiny feature matrices: `archs` x `packages`, low-magnitude
    noise so synthetic positives (which add +3 to lead columns) stand out."""
    rng = np.random.default_rng(7)
    dim = phylax_dim(TINY)
    rows, P, R = [], [], []
    for c in archs:
        for pk, link in packages:
            rows.append(Row(sha256=f"b-{c}-{pk}", path=f"benign/{c}/{pk}", chip=c, label="benign",
                            source="zig", package=pk, linkage=link, stripped=True, size=1024,
                            family="", packed="none", endian="little", collected="", approval_ref=""))
            xp = np.zeros(dim)
            xp[:12] = rng.random(12) * 0.1
            xp[70:78] = rng.random(8) * 0.1
            xr = rng.random(TINY.raw_dim) * 0.1
            P.append(sparse.csr_matrix(xp))
            R.append(sparse.csr_matrix(xr))
    return rows, sparse.vstack(P).tocsr(), sparse.vstack(R).tocsr()


# (4) synthetic positives span every split dimension
def test_synthetic_self_test_spans_dimensions():
    rows, Xp, Xr = _tiny_benign([("b0", "static"), ("b1", "dynamic")])
    Xp_pos, Xr_pos, pos = evaluation.synthetic_self_test_set(Xp, Xr, rows, TINY, seed=1337)
    assert Xp_pos.shape == (len(rows), phylax_dim(TINY))
    assert Xr_pos.shape == (len(rows), TINY.raw_dim)
    assert {r.chip for r in pos} == set(ARCHS)
    assert len({r.family for r in pos}) >= 2
    assert {r.packed for r in pos} == {"none", "upx"}
    assert {r.linkage for r in pos} == {"static", "dynamic"}
    assert all(r.label == "malicious" and r.source == evaluation.SELF_TEST_SOURCE for r in pos)
    ds = sorted(r.collected for r in pos)
    span_days = (np.datetime64(ds[-1]) - np.datetime64(ds[0])) / np.timedelta64(1, "D")
    assert span_days > 365


# (5) with labels shuffled, the detector sits at chance (AUROC CI includes 0.5)
def test_random_labels_auroc_ci_includes_half():
    rng = np.random.default_rng(3)
    n = 60
    chips = np.array([ARCHS[i % 7] for i in range(n)], object)
    groups = np.array([f"g{i % 10}" for i in range(n)], object)
    y_true = np.array([i % 2 for i in range(n)])
    X = np.zeros((n, 8))
    for i in range(n):
        X[i] = rng.normal(3.0 if y_true[i] else 0.0, 0.5, 8)
    X = sparse.csr_matrix(np.clip(X, 0.0, None))
    folds, y_shuf = evaluation.random_labels_folds(y_true, groups, 1337)
    py, ps, _ = evaluation._pool_folds(X, folds, y_shuf, chips, groups, cfg=TINY, seed=1337)
    lo, hi = evaluation.bootstrap_ci(py, ps, evaluation.auroc, n=500, seed=1337)
    assert lo <= 0.5 <= hi


# (6) the harness runs end to end and writes a report with all seven tests
def test_run_harness_writes_report_with_all_tests_and_banner(tmp_path):
    # 10 packages/chip so every per-fold calibration slice keeps both classes
    # (the detector's sigmoid calibrator cross-validates the 20% slice).
    rows, Xp, Xr = _tiny_benign([(f"p{i}", "static") for i in range(10)])
    out = tmp_path / "eval.md"
    summary = evaluation.run_harness(rows, Xp, Xr, cfg=TINY, out_path=out, seed=1337,
                                     n_estimators=30, n_boot=200)
    text = out.read_text(encoding="utf-8")
    for token in ["LOAO", "static-only", "held-out-family", "train-old/test-new",
                  "packed-vs-unpacked", "random-labels", "chip-blindness"]:
        assert token in text, token
    assert "SELF-TEST" in text
    assert "SELF-TEST" in summary


# (7) the fixed core set excludes every exotic chip, so no core fold test can
# train or score on one: every fold test runs on exactly the rows _core_split
# keeps, and the real fold builders never place an exotic chip in any fold.
def test_core_restriction_keeps_exotic_out_of_every_fold_test():
    # CORE_CHIPS is exactly the seven training architectures, fixed by design
    assert set(evaluation.CORE_CHIPS) == set(ARCHS)
    exotic = ["sh4", "m68k", "sparc"]
    chips = np.array(["arm", "sh4", "mips", "m68k", "x86_64", "sparc", "ppc", "aarch64"], object)
    core, idx = evaluation._core_split(chips)
    assert set(core) <= set(evaluation.CORE_CHIPS)
    assert not (set(exotic) & set(core))
    # the rows that feed every fold-based test carry no exotic chip
    kept = np.asarray(chips)[idx]
    assert not np.isin(kept, exotic).any()
    # and the real fold builders, run on those rows, place no exotic chip in any
    # training or test fold
    for folds in (evaluation.loao_folds(kept), evaluation.leave_isa_family_out_folds(kept)):
        assert folds
        for tr, te in folds:
            assert not np.isin(kept[tr], exotic).any()
            assert not np.isin(kept[te], exotic).any()


# (8) the never-seen report states a real per-chip false-alarm rate, with honest
# notes for a chip lacking its own benign or (currently) any malware. _report is
# pure formatting, so this needs no model fit.
def test_never_seen_report_states_per_chip_false_alarm_and_notes():
    rows, _, _ = _tiny_benign([("p0", "static")], ["arm"])  # a token corpus for the summary
    never_seen = [
        {"chip": "sh4", "n_benign": 8, "n_malware": 5, "phylax": (0.80, 0.0), "raw": (0.40, 0.0)},
        {"chip": "m68k", "n_benign": 8, "n_malware": 0,
         "phylax": (float("nan"), 0.0), "raw": (float("nan"), 0.0)},
        {"chip": "sparc", "n_benign": 0, "n_malware": 3,
         "phylax": (float("nan"), float("nan")), "raw": (float("nan"), float("nan"))},
    ]
    lines = evaluation._report(rows, TINY, False, evaluation.LEAD, 0, [], [],
                               0.5, {}, float("nan"), float("nan"), [], [], never_seen)
    text = "\n".join(lines)
    # the blanket "not a true per-chip false-alarm measurement" caveat is gone
    assert "not a true per-chip false-alarm measurement" not in text
    # sh4 (own benign + malware): real detection and false-alarm numbers
    assert "| sh4 | 8 | 5 | 80.0% | 0.0% | 40.0% | 0.0% |" in text
    # m68k (own benign, no malware yet): detection n/a, honest note
    assert "| m68k | 8 | 0 | n/a |" in text
    assert "no malware" in text
    # sparc (malware but no own benign): nothing measurable, honest note
    assert "| sparc | 0 | 3 | n/a | n/a | n/a | n/a |" in text
    assert "no clean programs of its own" in text


# (9) the never-seen result for an exotic chip uses THAT chip's own benign
def test_never_seen_measures_exotic_chip_on_its_own_benign():
    # core chips + sh4 (never-seen), each with its own 6 benign programs
    rows, Xp, Xr = _tiny_benign([(f"p{i}", "static") for i in range(6)], ARCHS + ["sh4"])
    Xp_pos, Xr_pos, pos = evaluation.synthetic_self_test_set(Xp, Xr, rows, TINY, seed=1337)
    full_rows = list(rows) + pos
    Xp_full = sparse.vstack([Xp, Xp_pos]).tocsr()
    Xr_full = sparse.vstack([Xr, Xr_pos]).tocsr()

    y, chips, _ = evaluation._arrays(full_rows)[:3]
    core = list(evaluation.CORE_CHIPS)
    chosen_cols = evaluation._cols_for(TINY, evaluation.LEAD)
    core_benign = np.flatnonzero((y == 0) & np.isin(chips, core))
    pruner = ChipLeakPruner().fit(Xp_full[core_benign][:, chosen_cols], chips[core_benign], seed=1337)

    recs = evaluation._never_seen(full_rows, Xp_full, Xr_full, core, chosen_cols,
                                  pruner, TINY, 1337, 30)

    # only never-seen chips are measured; no core chip appears in the result
    assert recs and all(r["chip"] not in evaluation.CORE_CHIPS for r in recs)
    sh4 = next(r for r in recs if r["chip"] == "sh4")
    # the negative set / threshold come from sh4's OWN 6 benign + its own malware
    assert sh4["n_benign"] == 6 and sh4["n_malware"] == 6
    # a realised per-chip false-alarm rate was computed from sh4's own benign
    assert not np.isnan(sh4["phylax"][1])
    assert not np.isnan(sh4["raw"][1])


# (10) fold pruning: every fold's chip-leak pruner is fitted on that fold's
# training benign only, so it never sees the held-out chip or any test row
def _spy_pruner(fits):
    """A ChipLeakPruner that records (chip set, X.shape) for every fit."""
    class SpyPruner(ChipLeakPruner):
        def fit(self, X, chips, *, seed=1337):
            fits.append((set(np.asarray(chips).tolist()), X.shape))
            return super().fit(X, chips, seed=seed)
    return SpyPruner


def test_fold_pruning_never_sees_test_rows(monkeypatch):
    fits = []
    monkeypatch.setattr(evaluation, "ChipLeakPruner", _spy_pruner(fits))
    rows, Xp, Xr = _tiny_benign([(f"p{i}", "static") for i in range(10)])
    Xp_pos, _, pos = evaluation.synthetic_self_test_set(Xp, Xr, rows, TINY, seed=1337)
    all_rows = list(rows) + pos
    X = sparse.vstack([Xp, Xp_pos]).tocsr()[:, evaluation._cols_for(TINY, evaluation.LEAD)]
    y, chips, groups = evaluation._arrays(all_rows)[:3]
    folds = evaluation.loao_folds(chips)
    log = []
    evaluation._pool_folds(X, folds, y, chips, groups, cfg=TINY, seed=1337, n_est=30,
                           prune=True, dropped=log)
    assert len(fits) == len(folds)
    assert len(log) == len(folds)
    for (fit_chips, shape), (tr, te) in zip(fits, folds):
        assert fit_chips == set(chips[tr][y[tr] == 0].tolist())
        assert fit_chips.isdisjoint(set(chips[te].tolist()))
        assert shape == (len(tr[y[tr] == 0]), X.shape[1])  # the fold's training benign, nothing else
        assert len(tr[y[tr] == 0]) < len(tr)                # malware in training, kept out of the fit


# (11) static-only compares static malware with static benign only
def test_static_only_uses_static_rows_on_both_sides():
    y, chips, groups, families, packed, linkage, collected = _builder_arrays()
    folds = evaluation.static_only_folds(y, groups, linkage, 1337)
    assert folds
    for tr, te in folds:
        rows = np.concatenate([tr, te])
        assert set(linkage[rows].tolist()) == {"static"}
        assert set(y[rows].tolist()) == {0, 1}


# (12) held-out-family keeps a near-copy group that mixes families on one side
def test_held_out_family_keeps_mixed_family_groups_on_one_side():
    y, chips, groups, families, packed, linkage, collected = _builder_arrays()
    groups[14] = groups[15] = "mix"
    assert families[14] != families[15]
    folds = evaluation.held_out_family_folds(y, groups, families, 1337)
    assert folds
    for tr, te in folds:
        assert set(groups[tr].tolist()).isdisjoint(set(groups[te].tolist()))


def _sh4_fixture():
    """Core chips + sh4 (never-seen), each with 6 benign programs, plus
    synthetic positives; the pruner is fitted on core benign (as in (9))."""
    rows, Xp, Xr = _tiny_benign([(f"p{i}", "static") for i in range(6)], ARCHS + ["sh4"])
    Xp_pos, Xr_pos, pos = evaluation.synthetic_self_test_set(Xp, Xr, rows, TINY, seed=1337)
    full_rows = list(rows) + pos
    Xp_full = sparse.vstack([Xp, Xp_pos]).tocsr()
    Xr_full = sparse.vstack([Xr, Xr_pos]).tocsr()
    y, chips, _ = evaluation._arrays(full_rows)[:3]
    core = list(evaluation.CORE_CHIPS)
    chosen_cols = evaluation._cols_for(TINY, evaluation.LEAD)
    core_benign = np.flatnonzero((y == 0) & np.isin(chips, core))
    pruner = ChipLeakPruner().fit(Xp_full[core_benign][:, chosen_cols], chips[core_benign], seed=1337)
    return rows, full_rows, Xp_full, Xr_full, core, chosen_cols, pruner


# (13) the never-seen test reports AUROC and 95% CIs next to detection
def test_never_seen_reports_auroc_and_cis():
    rows, full_rows, Xp_full, Xr_full, core, chosen_cols, pruner = _sh4_fixture()
    recs = evaluation._never_seen(full_rows, Xp_full, Xr_full, core, chosen_cols,
                                  pruner, TINY, 1337, 30, n_boot=200)
    sh4 = next(r for r in recs if r["chip"] == "sh4")
    for name in ("phylax", "raw"):
        a, (lo, hi) = sh4[f"{name}_auroc"]
        assert 0.0 <= a <= 1.0
        assert lo <= a <= hi
        dlo, dhi = sh4[f"{name}_ci"]
        assert 0.0 <= dlo <= dhi <= 1.0
    text = "\n".join(evaluation._report(rows, TINY, False, evaluation.LEAD, 0, [], [],
                                        0.5, {}, float("nan"), float("nan"), [], [],
                                        never_seen=recs))
    assert "PHYLAX AUROC [95% CI]" in text
    assert "| sh4 | 6 | 6 |" in text


# (14) REAL mode end to end: malware rows (not synthetic-sourced) give a report
# without the SELF-TEST banner and with every test, the never-seen table and
# per-fold pruning in the model card
def test_run_harness_real_mode_reports_every_test(tmp_path, monkeypatch):
    import dataclasses
    fits = []
    monkeypatch.setattr(evaluation, "ChipLeakPruner", _spy_pruner(fits))
    rows, Xp, Xr = _tiny_benign([(f"p{i}", "static") for i in range(10)], ARCHS + ["sh4"])
    Xp_pos, Xr_pos, pos = evaluation.synthetic_self_test_set(Xp, Xr, rows, TINY, seed=1337)
    real = []
    for i, r in enumerate(pos):
        # rows 4k and 4k+1 (one of each family) share one near-copy group
        pkg = f"mb-pair-{i // 4:03d}" if i % 4 < 2 else f"mb-solo-{i:04d}"
        real.append(dataclasses.replace(r, sha256=f"mal-{i:04d}", source="malwarebazaar",
                                        approval_ref="test", package=pkg))
    out = tmp_path / "eval.md"
    summary = evaluation.run_harness(list(rows) + real, sparse.vstack([Xp, Xp_pos]).tocsr(),
                                     sparse.vstack([Xr, Xr_pos]).tocsr(), cfg=TINY, out_path=out,
                                     seed=1337, n_estimators=30, n_boot=100)
    text = out.read_text(encoding="utf-8")
    assert "SELF-TEST" not in text
    assert "SELF-TEST" not in summary
    for token in ["## LOAO", "## leave-one-ISA-family-out", "## static-only", "## held-out-family",
                  "## train-old/test-new", "## packed-vs-unpacked", "## random-labels",
                  "## Never-seen chips", "## Calibration", "## chip-blindness", "## Example reasons",
                  "PHYLAX AUROC [95% CI]", "| sh4 |", "fitted inside every fold"]:
        assert token in text, token
    # every pruner fit sees the lead-block columns only: the raw-bytes baseline is never pruned
    lead = len(evaluation._cols_for(TINY, evaluation.LEAD))
    assert len(fits) > 1
    assert all(shape[1] == lead for _, shape in fits)
    assert Xr.shape[1] != lead
    # the console summary keeps the per-fold range apart from the all-core pruner's count
    assert "per fold in the fold tests (LOAO included), pruned on each fold's training benign" in summary
    assert "by the pruner fitted on all core-chip benign (never-seen, chip-blindness, examples)" in summary
