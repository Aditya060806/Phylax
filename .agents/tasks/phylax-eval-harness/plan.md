# Implementation Plan — PHYLAX evaluation harness + model + chip-leak pruning

Scope: add a LightGBM detector, a raw-bytes baseline, a chip-leak pruning step, a 7-test
evaluation harness with detection@1%FPR + AUROC (each with a 95% CI), calibration, equal
per-chip weighting, and a `phylax eval` command that writes `reports/eval.md`. Validated
end-to-end on the current clean-only manifest using a clearly-labelled SYNTHETIC positive
set (self-test). No feature-extraction changes; `FEATURE_VERSION` stays `v8`. Adding real
malware later needs only `phylax build` + rerun `phylax eval` — no code change.

All commands use the venv interpreter. The repo is NOT git; work in place. Features for the
current 385 benign rows are already cached under `.cache/features/v8/` (verified), so the
harness loads from cache via `phylax.dataset.load_matrices`.

## Decisions settled here (the open points)

- **Placeholder-positive mechanism (self-test):** when the manifest contains zero rows with
  `label == "malicious"`, the harness runs in SELF-TEST mode. It fabricates an in-memory
  synthetic positive set: for each synthetic row, clone a deterministically chosen benign
  feature vector (both the PHYLAX and raw matrices) and add a fixed, seeded perturbation to a
  seeded set of ~64 columns so the positives are separable (non-degenerate ROC), then assign
  synthetic metadata that spans every split dimension — all 7 chips, two sentinel families
  (`synth-alpha`, `synth-beta`), a spread of `collected` dates (2016→2026), a `none`/`upx`
  `packed` mix, and a `static`/`dynamic` `linkage` mix — with `label="malicious"`,
  `source="__SELF_TEST__"`, `approval_ref="__SELF_TEST__"`, and fake `sha256`/`path`. Benign
  rows (which have empty `collected`/`family`) are given deterministic pseudo-dates in-memory
  ONLY in self-test mode so the date split is populated on both classes. Nothing is written to
  `data/manifest.csv` or disk. Every stdout line and report section is stamped as a plumbing
  self-test, not a detection result. Rejected alternative: relabelling benign as positives —
  it yields chance-level numbers but cannot populate held-out-family or train-old/test-new
  (benign carry no family and no dates), so not all plumbing would execute.
- **Calibration:** Platt/sigmoid via `CalibratedClassifierCV(estimator=..., method="sigmoid",
  cv="prefit")`. The LightGBM model is fit on ~80% of the training groups (grouped by
  `package`, seeded); the sigmoid is fit on the held-out ~20% calibration slice. This keeps
  calibration inside the training data (the LOAO held-out chip is never touched). Isotonic is
  rejected: with the tens-of-positives counts expected from real malware it overfits and
  produces step artifacts; sigmoid is stable on small/imbalanced data.
- **95% confidence interval:** stratified percentile bootstrap — 2000 resamples, seed 1337,
  resampling the pooled test predictions with replacement, stratified by label, reporting the
  2.5th/97.5th percentiles. One uniform method for both detection@1%FPR and AUROC.
- **p-code / shape inclusion (LOAO ablation):** the model's feature set always includes the
  chip-neutral lead blocks (syscalls + string-dense + string-tokens). Each of {shape, pcode}
  is added only if it raises the LOAO primary metric (mean detection@1%FPR over held-out
  chips) by at least a fixed margin (2 percentage points AND the gain's 95% CI not overlapping
  zero). The harness runs this ablation (4 block-sets × LOAO) and records the decision; on the
  clean-only self-test the decision defaults to lead-only and is stamped as a self-test
  artifact (placeholder positives make the comparison meaningless, but the mechanism runs).
- **Chip-leak pruning (measurable, reproducible):** reuse the chip-prediction probe idea from
  `scripts/corpus_report.py`, applied per feature. Score each feature by mutual information
  between its binarized (presence/absence) value and the chip, over training rows only
  (`sklearn.feature_selection.mutual_info_classif`, `discrete_features=True`,
  `random_state=seed`). Build a null by recomputing MI on seed-permuted chip labels (5 shuffles)
  and take the 99th percentile of the null MI as the cutoff; drop every feature whose real MI
  exceeds it ("predicts the chip strongly" beyond chance). The pruner is fit on each split's
  training rows only (so LOAO never sees the held-out chip). The report records columns
  scored/dropped per block and the chip-blindness probe accuracy on benign before vs after
  pruning.

Model params come from `configs/default.yaml` (`n_estimators=300`, `max_depth=6`,
`learning_rate=0.05`, `seed=1337`). Feature dims use `FeatureConfig()` defaults, which match
the config and the cached `v8` features (do not change them or the cache is invalidated).

**Hard constraint on all new/edited `phylax/**` code:** `tests/test_pipeline.py::`
`test_package_never_executes_anything` scans every `phylax/*.py` for the regex
`subprocess | os.system | os.exec | os.spawn | Popen | eval( | exec(`. The harness never needs
any of these. Do NOT write the literal substrings `eval(` or `exec(` anywhere (code, strings,
comments, docstrings), and never write a `.eval(` method call. Say "the `phylax eval` command"
without a trailing parenthesis; use "evaluation"/"self-test"/"rerun the same command". Report
strings live inside `phylax/evaluation.py`, so they are scanned too.

---

- [ ] 1. Create `phylax/model.py`: the detector, the chip-leak pruner, and the feature-block
      map, with unit tests. `block_slices(cfg)` returns the named column ranges of the PHYLAX
      vector — `sys (0:33)`, `str_dense (33:50)`, `shape (50:70)`, `pcode (70:65606)`,
      `str_tokens (65606:69702)` — derived from `syscalls.names()`/`strings_consts.names()`/
      `shape.names()` lengths, not hard-coded. `ChipLeakPruner` (`fit(X, chips)` →
      MI-vs-null column mask per the decision above; `transform(X)` drops masked columns;
      exposes `.n_dropped`/`.scored_`). `PhylaxDetector` wraps `LGBMClassifier(n_estimators,
      max_depth, learning_rate, random_state)` with: equal-per-chip sample weights
      (`weight_i ∝ 1/n(chip_i, label_i)` so each chip — and each class within a chip —
      contributes equal mass), an optional block selection + `ChipLeakPruner` fit on training
      rows, sigmoid calibration on a grouped (by `package`) held-out slice of the training set,
      `predict_proba`, and `reasons(x, k=5)` returning the top-5 plain-English drivers from
      LightGBM per-sample contributions mapped through a `REASON_TEMPLATES` table keyed on the
      dense feature names from `phylax.features.feature_name` (hashed `pcode#`/`string#` buckets
      get a generic phrasing). The raw-bytes baseline is the same `PhylaxDetector` trained on
      `X_raw` with block-selection/pruning disabled.
      Files: `phylax/model.py`, `tests/test_model.py`
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_model.py` — new tests pass
      (block boundaries equal the live feature dims; equal-per-chip weights sum equally per
      chip; `ChipLeakPruner` drops an injected chip-revealing column and keeps a chip-neutral
      one; calibrated probabilities stay in [0,1] and are monotone in the raw score;
      `reasons()` returns 5 named strings). Also run
      `.\.venv\Scripts\python.exe -m pytest -q tests/test_pipeline.py::test_package_never_executes_anything`
      — still passes (no banned tokens in `phylax/model.py`).

- [ ] 2. Create `phylax/evaluation.py`: metrics, the seven split builders, the self-test
      synthetic-positive generator, the ablation, and the report writer, with unit tests.
      Metrics: `detection_at_fpr(y, scores, fpr=0.01)` (interpolate TPR on the `roc_curve` at
      FPR 0.01), `auroc`, and `bootstrap_ci(y, scores, metric_fn)` (2000 resamples, seed 1337,
      label-stratified, 2.5/97.5 percentiles). Split builders each yield grouped train/test
      index sets and pool out-of-fold test predictions: `loao` (leave one chip out; group=chip),
      `static_only` (negatives = static benign; `StratifiedGroupKFold` by `package`),
      `held_out_family` (leave one family out), `train_old_test_new` (split by median
      `collected` date), `packed_unpacked` (train unpacked, test packed; 1%-FPR threshold from
      unpacked benign), `random_labels` (seed-shuffled labels under grouped CV; expect AUROC CI
      to include 0.5), and `chip_blindness` (reuse a local `chip_probe(X, chips, groups)` that
      mirrors `scripts/corpus_report.py::probe` — `MaxAbsScaler` + liblinear
      `LogisticRegression`, `GroupKFold` by `package` — reported per block and before/after
      pruning). `synthetic_self_test_set(...)` builds the in-memory positive matrices + synthetic
      `dataset.Row`s per the placeholder decision. `select_blocks(...)` runs the LOAO ablation
      and returns the chosen block set + the recorded decision. `run_harness(rows, Xp, Xr,
      cache/cfg, out_path, seed)` detects real-vs-self-test mode, assembles the dataset, runs all
      seven tests for PHYLAX and the raw baseline, and writes `reports/eval.md` (UTF-8, mirroring
      `corpus_report.py`'s builder style) with an unmistakable ASCII self-test banner at the top
      and on every table caption when synthetic, the corpus summary (`dataset.summary`), the model
      card (params, equal per-chip weighting, calibration method, selected blocks, chip-leak
      columns dropped), the seven test tables (detection@1%FPR [95% CI] and AUROC [95% CI], PHYLAX
      vs baseline), a calibration reliability table, the chip-blindness before/after-pruning table,
      and example top-5 reasons for a few verdicts; it returns a summary string for stdout.
      Files: `phylax/evaluation.py`, `tests/test_evaluation.py`
      Depends on: item 1 (`PhylaxDetector`, `ChipLeakPruner`, `block_slices`).
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_evaluation.py` — new tests pass
      (detection@1%FPR matches a hand-built ROC; `bootstrap_ci` brackets the point estimate; each
      split builder yields disjoint train/test groups; the self-test set spans all 7 chips, ≥2
      families, both packed states, both linkages, and a date range; random-labels AUROC CI
      includes 0.5; `run_harness` on a tiny in-memory dataset writes a report containing all seven
      test headings and the self-test banner).

- [ ] 3. Wire the `phylax eval` command into `phylax/cli.py`. Add `cmd_eval(args)` (near
      `cmd_build`) that loads the manifest, calls `dataset.load_matrices(rows, cache=ROOT/".cache")`,
      warns if any manifest rows are uncached (directing the user to run `phylax build` first),
      calls `phylax.evaluation.run_harness(...)`, prints the returned summary (with the self-test
      banner when applicable), and returns 0. In `main()`, register an `eval` subparser next to
      `stats` with `--report` (default `reports/eval.md`), `--config` (default
      `configs/default.yaml`), and `--seed` (default 1337), `set_defaults(fn=cmd_eval)`. Update the
      module docstring command list.
      Files: `phylax/cli.py`
      Depends on: item 2.
      Verify: `.\.venv\Scripts\python.exe -m phylax.cli eval --report reports/eval.md` runs to
      completion and writes `reports/eval.md`; confirm the file contains all seven tests
      (LOAO, static-only, held-out-family, train-old/test-new, packed-vs-unpacked, random-labels,
      chip-blindness), each with detection@1%FPR and AUROC plus 95% CIs, a raw-bytes baseline
      comparison, the calibration and chip-leak-pruning sections, and the unmistakable SELF-TEST
      banner. Then run the full suite:
      `.\.venv\Scripts\python.exe -m pytest -q` — all tests pass, including
      `test_package_never_executes_anything`.

---

## Digest

Build/test commands (verified during exploration):
- Interpreter: `d:\Endeavors\Coding\Projects\Phylax\.venv\Scripts\python.exe`.
- Test suite: `.\.venv\Scripts\python.exe -m pytest -q` — **35 passed in ~13s today** (green base).
- CLI entry: `.\.venv\Scripts\python.exe -m phylax.cli <cmd>` (console script `.venv\Scripts\phylax.exe`
  also exists). No dependency install needed: `lightgbm 4.7.0`, `scikit-learn 1.9.1`, numpy, scipy,
  pyyaml, lief, pypcode, pytest are all importable in the venv.
- Features already cached: `.cache/features/v8/` has 385 `.npz` files (one per manifest row).

Live feature layout (verified via `features.phylax_dim`/`dense_names`): `phylax_dim = 69702`,
`raw_dim = 4096`; dense `dn = 70`; blocks `sys [0:33]`, `str_dense [33:50]`, `shape [50:70]`,
`pcode [70:65606]`, `str_tokens [65606:69702]`. Lead (chip-neutral) blocks = sys + str_dense +
str_tokens. Derive these ranges at runtime from the `names()` lengths; do not hard-code.

Manifest state today (`data/manifest.csv`, verified): 385 rows, all `label=benign`,
`chip` 55 each across 7 chips, `linkage` 308 dynamic / 77 static, `packed` all `none`,
`family` all empty, `collected` all empty (1 distinct = ""), `endian` 275 little / 110 big,
`source` openwrt-23.05.5 (308) / debian-static (35) / zig-musl-opensource (28) /
zig-musl-selfbuilt (14). Consequence: no real positives, no dates, no families, no packed rows —
so the self-test must synthesize positives AND the split metadata (dates on benign in-memory).

Files the plan touches:

- **`phylax/model.py`** (NEW). Public surface to add:
  - `block_slices(cfg: FeatureConfig) -> dict[str, slice]` — ranges above from `names()` lengths.
  - `class ChipLeakPruner`: `fit(self, X, chips, *, seed=1337) -> self`, `transform(self, X)`,
    attrs `.mask_`, `.n_dropped`, `.scored_`. MI-vs-permutation-null per the pruning decision.
  - `class PhylaxDetector`: `__init__(self, *, blocks=None, prune=False, n_estimators=300,
    max_depth=6, learning_rate=0.05, seed=1337)`; `fit(self, X, y, chips, groups) -> self`
    (equal-per-chip/-class `sample_weight`; optional block select + `ChipLeakPruner`; LightGBM on a
    grouped 80% train slice; sigmoid `CalibratedClassifierCV(estimator=booster_wrapper,
    method="sigmoid", cv="prefit")` on the 20% slice); `predict_proba(self, X) -> np.ndarray`;
    `reasons(self, x, k=5) -> list[str]` via LightGBM per-sample contributions +
    `REASON_TEMPLATES` over `features.feature_name(i, cfg)`.
  - Baseline = `PhylaxDetector(blocks=None, prune=False)` trained on `X_raw`.
  - Test: `tests/test_model.py` (NEW) — tiny seeded synthetic sparse matrices; no `bins` fixture.
  - Verified today: module does not exist yet; `phylax/features/__init__.py` provides `FeatureConfig`,
    `dense_names`, `phylax_dim`, `feature_name`; `LGBMClassifier` accepts scipy CSR; sklearn
    `CalibratedClassifierCV` takes `estimator=` (1.9.1). Must satisfy the no-exec scan.

- **`phylax/evaluation.py`** (NEW). Public surface to add: `detection_at_fpr`, `auroc`,
  `bootstrap_ci`, `chip_probe`, the seven split builders (`loao`, `static_only`,
  `held_out_family`, `train_old_test_new`, `packed_unpacked`, `random_labels`, `chip_blindness`),
  `synthetic_self_test_set`, `select_blocks` (LOAO ablation), `run_harness(rows, Xp, Xr, *, cfg,
  out_path, seed=1337) -> str`, and a private report builder (list-of-lines → UTF-8 file, like
  `corpus_report.main`). Mode switch: self-test iff no `row.label == "malicious"`.
  - Test: `tests/test_evaluation.py` (NEW) — metrics on a hand-built ROC, split disjointness,
    self-test coverage, random-labels≈chance, `run_harness` tiny-dataset smoke writing a temp report.
  - Verified today: `scripts/corpus_report.py::probe` is the probe to mirror (GroupKFold by
    `package`, `MaxAbsScaler` + liblinear OneVsRest `LogisticRegression`); `dataset.load_matrices`
    returns `(Xp, Xr, kept)` row-aligned; `dataset.Row` fields are
    `sha256,path,chip,label,source,package,linkage,stripped,size,family,packed,endian,collected,approval_ref`;
    `dataset.summary(rows)` renders the chip×label table. Must satisfy the no-exec scan — in
    particular report strings must not contain `eval(`/`exec(`.

- **`phylax/cli.py`** (MODIFY). Anchors (file read this session): module docstring command list at
  the top; `cmd_build` and `cmd_stats` defined around the lower third; `MANIFEST = ROOT/"data"/
  "manifest.csv"` constant already present; `main()` builds subparsers and ends with the
  `st = sub.add_parser("stats", ...)` block then `args = p.parse_args(argv); return args.fn(args)`.
  Add `cmd_eval` beside `cmd_build`; add the `eval` subparser immediately after the `stats` block;
  extend the docstring. No existing function changes.
  - Test covered by: `tests/test_pipeline.py::test_package_never_executes_anything` (whole package)
    and the item-3 end-to-end `phylax eval` run; full `pytest -q` must stay green.
  - Verified today: `python -m phylax.cli --help` lists `{scan,rosetta,gate,manifest,build,stats}`
    and exits 0; the `fn=`/`set_defaults` dispatch pattern is how every subcommand is wired.

- **`tests/test_model.py`**, **`tests/test_evaluation.py`** (NEW). Follow `tests/conftest.py`
  (`ROOT`, `ARCHS`) and the `from conftest import ...` style in `tests/test_dataset.py`. These use
  small in-memory matrices and do not depend on the `bins`/OpenWrt fixtures, so they always run
  (no skips) and finish fast.

What I verified today (so the coder need not re-check): the full suite is green (35 passed); all
385 features are cached (`v8`); library versions and the key sklearn/lightgbm APIs import cleanly;
the manifest is clean-only with empty `collected`/`family` and all-`none` `packed`; the feature
block boundaries above are exact. Not yet verified (the coder confirms at implementation): the
precise self-test runtime of a full `phylax eval` (expected a few minutes, dominated by the LOAO
ablation's pcode variants) and LightGBM's per-sample contribution call shape for `reasons()`.
