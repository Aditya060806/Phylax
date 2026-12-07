import numpy as np
import pytest
from scipy import sparse

from phylax.features import FeatureConfig, dense_names, phylax_dim
from phylax.features import strings_consts, syscalls
from phylax.model import (ChipLeakPruner, PhylaxDetector, block_slices,
                          equal_chip_weights)


# (a) block boundaries come from the live dims, not hard-coded numbers
def test_block_slices_match_live_dims():
    cfg = FeatureConfig()
    sl = block_slices(cfg)
    n_sys = len(syscalls.names())
    n_str = len(strings_consts.names(cfg.string_dim))
    n_dense = len(dense_names(cfg))

    assert (sl["sys"].start, sl["sys"].stop) == (0, n_sys)
    assert (sl["str_dense"].start, sl["str_dense"].stop) == (n_sys, n_sys + n_str)
    assert (sl["shape"].start, sl["shape"].stop) == (n_sys + n_str, n_dense)
    assert (sl["pcode"].start, sl["pcode"].stop) == (n_dense, n_dense + cfg.pcode_dim)
    assert (sl["str_tokens"].start, sl["str_tokens"].stop) == (n_dense + cfg.pcode_dim, phylax_dim(cfg))

    # the blocks tile the whole vector with no gaps or overlap
    assert sl["str_dense"].start == sl["sys"].stop
    assert sl["shape"].start == sl["str_dense"].stop
    assert sl["pcode"].start == sl["shape"].stop
    assert sl["str_tokens"].start == sl["pcode"].stop

    # with the defaults these are the documented values
    assert (sl["sys"].start, sl["sys"].stop) == (0, 33)
    assert (sl["str_dense"].start, sl["str_dense"].stop) == (33, 50)
    assert (sl["shape"].start, sl["shape"].stop) == (50, 70)
    assert (sl["pcode"].start, sl["pcode"].stop) == (70, 65606)
    assert (sl["str_tokens"].start, sl["str_tokens"].stop) == (65606, 69702)


# (b) equal-per-chip weights give every chip the same total mass
def test_equal_chip_weights_balance_imbalanced_chips():
    chips = np.array(["arm"] * 10 + ["mips"] * 4)
    y = np.array([1] * 8 + [0] * 2 + [1] * 1 + [0] * 3)  # imbalanced within each chip
    w = equal_chip_weights(chips, y)
    arm = w[chips == "arm"].sum()
    mips = w[chips == "mips"].sum()
    assert arm == pytest.approx(mips)


# (c) the pruner drops a chip-revealing column and keeps neutral ones
def test_chip_leak_pruner_drops_revealing_column():
    nper = 20
    chips = np.array([0] * nper + [1] * nper)
    X = np.zeros((2 * nper, 3))
    X[:, 0] = chips.astype(float)          # presence == chip: a perfect chip tell
    X[:, 1] = 1.0                          # constant: carries no chip information
    X[:, 2] = np.tile([1.0, 0.0], nper)    # same pattern in both chips: neutral
    pruner = ChipLeakPruner().fit(sparse.csr_matrix(X), chips, seed=1337)

    assert not pruner.mask_[0]   # revealing column dropped
    assert pruner.mask_[1]       # constant kept
    assert pruner.mask_[2]       # neutral kept
    assert pruner.n_dropped == 1
    assert pruner.transform(sparse.csr_matrix(X)).shape[1] == 2


def _toy_detector():
    rng = np.random.default_rng(1)
    n = 80
    y = np.array([0, 1] * (n // 2))
    chips = np.array(["arm", "mips"] * (n // 2))
    groups = np.array([f"g{i % 5}" for i in range(n)])  # 5 packages, each with both classes
    X = np.zeros((n, 8))
    for i in range(n):
        X[i] = rng.normal(3.0 if y[i] == 1 else 0.0, 0.5, 8)
    X = np.clip(X, 0.0, None)
    Xs = sparse.csr_matrix(X)
    det = PhylaxDetector(blocks=None, prune=False, n_estimators=50, max_depth=3)
    det.fit(Xs, y, chips, groups)
    return det, Xs


# (d) calibrated scores are valid probabilities, monotone in the model score
def test_predict_proba_in_range_and_monotone():
    det, Xs = _toy_detector()
    p = det.predict_proba(Xs)
    assert p.shape == (Xs.shape[0],)
    assert p.min() >= 0.0 and p.max() <= 1.0

    pos = list(det.model_.classes_).index(1)
    base = det.model_.predict_proba(det._transform(Xs))[:, pos]
    order = np.argsort(base)
    assert np.all(np.diff(p[order]) >= -1e-9)


# (e) reasons returns exactly k non-empty strings
def test_reasons_returns_five_nonempty_strings():
    det, Xs = _toy_detector()
    out = det.reasons(Xs[0:1], k=5)
    assert len(out) == 5
    assert all(isinstance(s, str) and s.strip() for s in out)


# (f) a string-token reason quotes the file's real string when labels are given
def test_reasons_quote_real_string_with_col_labels():
    from phylax.features import feature_name

    cfg = FeatureConfig(pcode_dim=4, string_dim=4)
    col = block_slices(cfg)["str_tokens"].start + 2
    assert feature_name(col, cfg) == "string#2"
    rng = np.random.default_rng(1)
    n = 80
    y = np.array([0, 1] * (n // 2))
    chips = np.array(["arm", "mips"] * (n // 2))
    groups = np.array([f"g{i % 5}" for i in range(n)])
    X = np.zeros((n, phylax_dim(cfg)))
    X[:, col] = np.where(y == 1, 0.5, 0.0) + rng.uniform(0.0, 0.01, n)  # the only signal
    X[:, 0] = rng.uniform(0.0, 1.0, n)                                  # noise
    det = PhylaxDetector(cfg=cfg, blocks=None, prune=False, n_estimators=50, max_depth=3)
    det.fit(sparse.csr_matrix(X), y, chips, groups)
    x = sparse.csr_matrix(X[1:2])  # a malicious row

    labelled = det.reasons(x, k=1, col_labels={col: 'an embedded string such as "/bin/busybox"'})
    assert labelled == ['raises suspicion: an embedded string such as "/bin/busybox"']
    generic = det.reasons(x, k=1)
    assert generic == ["raises suspicion: a recurring embedded-string pattern"]
