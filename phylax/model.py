"""The PHYLAX detector: a chip-blind, calibrated malware classifier.

A LightGBM model trained with equal weight per chip (so no architecture
dominates), wrapped in a sigmoid calibrator (so a "94%" verdict means about
94%), with optional chip-leak pruning (drop any single feature that predicts
the chip) and top-5 plain-English reasons per verdict.

Static analysis only: this module trains and scores on cached feature
matrices. It never runs, spawns, or shells out (enforced by
tests/test_pipeline.py::test_package_never_executes_anything).
"""
from __future__ import annotations

from collections import Counter

import numpy as np
from lightgbm import LGBMClassifier
from scipy import sparse
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_selection import mutual_info_classif
from sklearn.frozen import FrozenEstimator
from sklearn.model_selection import GroupShuffleSplit, StratifiedShuffleSplit

from .features import FeatureConfig, dense_names, feature_name, phylax_dim
from .features import shape, strings_consts, syscalls

POSITIVE_LABEL = 1  # malicious


# ----------------------------------------------------------------- blocks
def block_slices(cfg: FeatureConfig) -> dict[str, slice]:
    """Named column ranges of the PHYLAX vector, derived from live dims.

    With the defaults these equal sys[0:33], str_dense[33:50], shape[50:70],
    pcode[70:65606], str_tokens[65606:69702]; the numbers are never hard-coded.
    """
    n_sys = len(syscalls.names())
    n_str_dense = len(strings_consts.names(cfg.string_dim))
    n_dense = len(dense_names(cfg))
    return {
        "sys": slice(0, n_sys),
        "str_dense": slice(n_sys, n_sys + n_str_dense),
        "shape": slice(n_sys + n_str_dense, n_dense),
        "pcode": slice(n_dense, n_dense + cfg.pcode_dim),
        "str_tokens": slice(n_dense + cfg.pcode_dim, phylax_dim(cfg)),
    }


# ----------------------------------------------------------------- weights
def equal_chip_weights(chips, y) -> np.ndarray:
    """Sample weights that give every (chip, label) cell equal total mass.

    weight_i is proportional to 1 / count(rows sharing (chip_i, label_i)), so
    the total weight summed over any one chip is the same across chips (equal
    weight per chip) and the benign:malicious imbalance is countered too.
    """
    chips_l = [c.item() if hasattr(c, "item") else c for c in chips]
    y_l = [v.item() if hasattr(v, "item") else v for v in y]
    counts = Counter(zip(chips_l, y_l))
    return np.array([1.0 / counts[(chips_l[i], y_l[i])] for i in range(len(y_l))], dtype=float)


# ----------------------------------------------------------------- pruning
class ChipLeakPruner:
    """Drop any single feature that predicts the chip more than noise would.

    For each column we measure the mutual information between its presence
    (value > 0) and the chip. A null distribution is built by recomputing that
    MI against seed-permuted chip vectors; a column is kept only when its real
    MI is at or below the 99th percentile of the pooled null.
    """

    def fit(self, X, chips, *, seed: int = 1337) -> "ChipLeakPruner":
        Xbin = X > 0
        Xbin = Xbin.astype(np.float64) if sparse.issparse(Xbin) else np.asarray(Xbin, dtype=np.float64)
        n_features = Xbin.shape[1]
        _, codes = np.unique(np.asarray(chips), return_inverse=True)
        if n_features == 0:
            self.scored_ = np.zeros(0)
            self.mask_ = np.zeros(0, dtype=bool)
            self.keep_idx_ = np.zeros(0, dtype=int)
            self.n_dropped = 0
            return self
        mi = mutual_info_classif(Xbin, codes, discrete_features=True, random_state=seed)
        rng = np.random.default_rng(seed)
        null = [mutual_info_classif(Xbin, rng.permutation(codes), discrete_features=True, random_state=seed)
                for _ in range(5)]
        cutoff = float(np.percentile(np.concatenate(null), 99))
        mask = mi <= cutoff
        if not mask.any():  # never leave downstream with zero columns
            mask = np.zeros(n_features, dtype=bool)
            mask[int(np.argmin(mi))] = True
        self.scored_ = mi
        self.mask_ = mask
        self.keep_idx_ = np.flatnonzero(mask)
        self.n_dropped = int((~mask).sum())
        return self

    def transform(self, X):
        if self.keep_idx_.size == 0:
            return X  # 0-feature passthrough
        return X[:, self.keep_idx_]


# ----------------------------------------------------------------- reasons
REASON_TEMPLATES: dict[str, str] = {
    # system calls
    "sys.socket": "opening a network socket",
    "sys.bind": "binding to a network port",
    "sys.listen": "listening for incoming connections",
    "sys.accept": "accepting incoming connections",
    "sys.connect": "connecting out to a remote host",
    "sys.sendto": "sending data over the network",
    "sys.recvfrom": "receiving data over the network",
    "sys.setsockopt": "tuning low-level socket options",
    "sys.fork": "forking a child process",
    "sys.execve": "launching another program",
    "sys.kill": "sending signals to other processes",
    "sys.prctl": "changing its own process attributes",
    "sys.setsid": "detaching into its own session",
    "sys.ptrace": "tracing or tampering with another process",
    "sys.open": "opening files",
    "sys.unlink": "deleting files",
    "sys.chmod": "changing file permissions",
    "sys.mmap": "mapping memory",
    "sys.mprotect": "changing memory protection",
    # string / constant indicators
    "str.downloader": "strings for a download tool (wget/tftp/curl)",
    "str.shell": "references to a command shell",
    "str.telnet": "telnet / port-23 references",
    "str.login_prompt": "login and password prompts",
    "str.perm_change": "chmod-style permission commands",
    "str.kill_cmd": "process-killing commands",
    "str.busybox": "busybox references",
    "str.watchdog": "watchdog-device references",
    "str.proc_fs": "/proc filesystem references",
    "str.dev_node": "/dev device-node references",
    "str.tmp_path": "temporary-directory paths",
    "str.http_verb": "embedded HTTP request lines",
    "str.user_agent": "an embedded HTTP user-agent",
    "str.ipv4": "hard-coded IPv4 addresses",
    "str.count_log": "the number of embedded strings",
    "str.mean_len": "the average embedded-string length",
    "str.printable_frac": "the fraction of printable bytes",
    # shape / structure
    "shape.file_size_log": "the overall file size",
    "shape.file_entropy": "the file's byte entropy",
    "shape.code_entropy": "the code section's entropy",
    "shape.ops_log": "the amount of decoded code",
    "shape.functions_log": "the number of functions",
    "shape.frac.CALL": "how often the code calls subroutines",
    "shape.frac.CALLIND": "how often the code makes indirect calls",
    "shape.frac.CBRANCH": "how branch-heavy the code is",
    "shape.frac.LOAD": "how often the code reads memory",
    "shape.frac.STORE": "how often the code writes memory",
    "shape.frac.INT_XOR": "how often the code XORs values (a packing hint)",
}


def describe_feature(name: str) -> str:
    """A short plain-English phrase for any feature name."""
    if name in REASON_TEMPLATES:
        return REASON_TEMPLATES[name]
    if name == "sys.distinct":
        return "the number of distinct system calls"
    if name.startswith("pcode#"):
        return "a recurring P-code n-gram pattern"
    if name.startswith("string#"):
        return "a recurring embedded-string pattern"
    if name.startswith("sys."):
        return f"the {name[4:]} system call"
    if name.startswith("shape.frac."):
        return f"the share of {name[len('shape.frac.'):]} operations in the code"
    if name.startswith("shape."):
        return f"a code-shape measure ({name[6:]})"
    if name.startswith("str."):
        return f"the '{name[4:]}' string indicator"
    return name


# ----------------------------------------------------------------- detector
class PhylaxDetector:
    """LightGBM detector with equal per-chip weighting and sigmoid calibration.

    `blocks` is an optional list of block names from `block_slices` to keep
    (None = use every column, as the raw-bytes baseline does). When `prune` is
    set, a `ChipLeakPruner` is fitted on the training matrix after block
    selection, so the model never sees a chip-revealing feature.
    """

    MIN_ROWS = 3  # a column must be non-zero in at least this many training rows

    def __init__(self, *, cfg: FeatureConfig | None = None, blocks: list[str] | None = None,
                 prune: bool = False, n_estimators: int = 300, max_depth: int = 6,
                 learning_rate: float = 0.05, seed: int = 1337):
        self.cfg = cfg or FeatureConfig()
        self.blocks = blocks
        self.prune = prune
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.learning_rate = learning_rate
        self.seed = seed

    # -- column selection ------------------------------------------------
    def _block_columns(self) -> np.ndarray | None:
        if self.blocks is None:
            return None
        sl = block_slices(self.cfg)
        cols: list[int] = []
        for name in self.blocks:
            s = sl[name]
            cols.extend(range(s.start, s.stop))
        return np.array(sorted(cols), dtype=int)

    def _select(self, X):
        return X if self.cols_ is None else X[:, self.cols_]

    def _transform(self, X):
        Xt = self._select(X)
        if self.pruner_ is not None:
            Xt = self.pruner_.transform(Xt)
        if getattr(self, "used_", None) is not None:
            Xt = Xt[:, self.used_]
        return Xt

    # -- training --------------------------------------------------------
    def fit(self, X, y, chips, groups) -> "PhylaxDetector":
        y = np.asarray(y)
        chips = np.asarray(chips)
        groups = np.asarray(groups)

        self.cols_ = self._block_columns()
        base_cols = np.arange(X.shape[1]) if self.cols_ is None else self.cols_
        Xsel = self._select(X)

        if self.prune:
            self.pruner_ = ChipLeakPruner().fit(Xsel, chips, seed=self.seed)
            Xp = self.pruner_.transform(Xsel)
            self.orig_index_ = np.asarray(base_cols)[self.pruner_.keep_idx_]
        else:
            self.pruner_ = None
            Xp = Xsel
            self.orig_index_ = np.asarray(base_cols)

        # Columns that are (almost) never set in training can't be split on, but
        # LightGBM still reserves histogram memory for each one; with 65k hashed
        # P-code columns that runs to gigabytes. Keep columns set in >= MIN_ROWS rows.
        nz = np.asarray((Xp != 0).sum(axis=0)).ravel()
        self.used_ = np.flatnonzero(nz >= self.MIN_ROWS)
        if self.used_.size == 0:
            self.used_ = np.array([int(np.argmax(nz))])
        Xp = Xp[:, self.used_]
        self.orig_index_ = self.orig_index_[self.used_]

        weights = equal_chip_weights(chips, y)

        # 80% model slice / 20% calibration slice, grouped by package so the
        # calibrator is judged on software the model was not fitted on.
        splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=self.seed)
        model_idx, cal_idx = next(splitter.split(Xp, y, groups))
        if len(np.unique(y[cal_idx])) < 2 or len(np.unique(y[model_idx])) < 2:
            # tiny or degenerate grouping: fall back to a stratified split
            strat = StratifiedShuffleSplit(n_splits=1, test_size=0.2, random_state=self.seed)
            model_idx, cal_idx = next(strat.split(np.zeros(len(y)), y))

        self.model_ = LGBMClassifier(n_estimators=self.n_estimators, max_depth=self.max_depth,
                                     learning_rate=self.learning_rate, random_state=self.seed, verbose=-1,
                                     max_bin=63, force_col_wise=True, histogram_pool_size=1024,
                                     n_jobs=2)
        self.model_.fit(Xp[model_idx], y[model_idx], sample_weight=weights[model_idx])

        self.calibrated_ = CalibratedClassifierCV(FrozenEstimator(self.model_), method="sigmoid")
        self.calibrated_.fit(Xp[cal_idx], y[cal_idx])

        classes = list(self.calibrated_.classes_)
        self.pos_idx_ = classes.index(POSITIVE_LABEL) if POSITIVE_LABEL in classes else len(classes) - 1
        return self

    # -- scoring ---------------------------------------------------------
    def predict_proba(self, X) -> np.ndarray:
        """P(malicious) in [0, 1] for every row of X."""
        return self.calibrated_.predict_proba(self._transform(X))[:, self.pos_idx_]

    def reasons(self, x, k: int = 5, col_labels: dict[int, str] | None = None) -> list[str]:
        """Top-k plain-English drivers of the verdict for a single row x.

        `col_labels` optionally maps an original PHYLAX column index to a phrase
        naming the real text behind a hashed string-token column (taken from the
        scored file's own strings); other columns keep the generic description."""
        Xt = self._transform(x)
        dense = Xt.toarray() if sparse.issparse(Xt) else np.asarray(Xt)
        contrib = self.model_.booster_.predict(dense, pred_contrib=True)[0][:-1]  # drop the bias term
        top = np.argsort(np.abs(contrib))[::-1][:k]
        out = []
        for j in top:
            orig_i = int(self.orig_index_[j])
            verb = "raises" if contrib[j] > 0 else "lowers"
            name = feature_name(orig_i, self.cfg)
            if col_labels and name.startswith("string#") and orig_i in col_labels:
                phrase = col_labels[orig_i]
            else:
                phrase = describe_feature(name)
            out.append(f"{verb} suspicion: {phrase}")
        return out
