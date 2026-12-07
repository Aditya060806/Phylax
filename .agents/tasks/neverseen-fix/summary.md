# Never-seen-chip fix — summary

## Goal
Make the "never-seen chip" test actually hold the exotic chips (sh4, m68k, sparc)
out of training and measure a **real per-chip false-alarm rate on their own clean
programs**, instead of silently pulling them into training now that the corpus has
24 benign programs for them.

## Outcome
Done and verified. `.\.venv\Scripts\python.exe -m pytest -q` → **69 passed, 2
warnings in 164.75s** (the 2 warnings are pre-existing, from
`test_random_labels_auroc_ci_includes_half`, unrelated to this change). No git in
this repo, so nothing was committed (work done in place as instructed).

## Files changed
- `phylax/evaluation.py` — core-set definition, the never-seen split and test, and the report prose.
- `tests/test_evaluation.py` — one existing test updated to the new contract + three new tests.

Nothing else was touched. `phylax/dataset.py` `FEATURE_VERSION` stays `"v8"`; the
`.cache/features/v8` cache still holds **486** files (unchanged); no
feature-extraction or malware-script change.

## What changed, precisely

### 1. Core (training) set is now fixed, not derived
- Added module constant `CORE_CHIPS = ("arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64")`.
- Added helper `_core_split(chips)` → `(core_chips_present, row_indices_of_core_rows)`.
- `_run` previously did `core = sorted(set(fchips[fy == 0]))` (every chip with ANY
  benign row). It now does `core, core_idx = _core_split(_arrays(full_rows)[1])`.
  So any chip outside `CORE_CHIPS` (sh4, m68k, sparc, and anything future) is
  "never-seen": it is excluded from `all_rows`/matrices before every fold-based
  test (LOAO, leave-one-ISA-family-out, static-only, held-out-family,
  train-old/test-new, packed-vs-unpacked, random-labels, chip-blindness) — exactly
  the restriction the code already applied to `core_idx`; only the definition of
  `core` changed. The never-seen test is the only thing that sees exotic rows.

### 2. Never-seen test measures a true per-chip false-alarm rate
- `never_seen_split(y, chips, core)` (signature simplified; the old
  `(y, groups, chips, core, seed)` no longer needed a held-out benign slice):
  train = **every core-chip row** (benign + malware); test = **every
  never-seen-chip row**. A chip's own clean programs are now the negative set.
- `_never_seen(...)` trains the detector (PHYLAX and the raw-bytes baseline) on
  core chips only, then, **per never-seen chip**, computes the 1%-false-alarm
  threshold from **that chip's own benign** (`np.quantile(own_benign, 0.99)`),
  the detection rate on **its own malware**, and the **realised false-alarm rate**
  on its own benign. Returns one dict per chip:
  `{chip, n_benign, n_malware, phylax:(detection, false_alarm), raw:(detection, false_alarm)}`.
  `detection` is n/a when the chip has no malware yet; both are n/a when it has no
  clean programs of its own (no per-chip threshold can be set). The threshold is
  no longer borrowed from core-chip benign.

### 3. Report prose
- "Never-seen chips" table columns are now:
  `chip | benign | malware | PHYLAX detection@1%FPR | PHYLAX false-alarm | raw-bytes detection@1%FPR | raw-bytes false-alarm`.
- The blanket "NOT a true per-chip false-alarm measurement" caveat is removed.
  Where a chip has its own benign, the real per-chip false-alarm number is stated.
  Explicit honest per-chip notes are emitted for a chip that lacks its own benign
  ("no clean programs of its own … left unmeasured (n/a)") or that has benign but
  no malware yet ("… but no malware imported yet …"). A SELF-TEST note is added to
  the section: in self-test the detection column is synthetic plumbing while the
  false-alarm column is measured on real benign.

### Self-test behaviour (no real malware yet)
Synthetic positives span all 10 chips, so after this change the never-seen test
exercises sh4/m68k/sparc using their **real benign** (8 each) as the negative set
and threshold source, plus synthetic positives — a genuine per-chip false-alarm
measurement on clean programs even before real malware is imported.

## Tests (tests/test_evaluation.py)
- **Updated** `test_never_seen_chips_are_never_trained_on`: new split contract —
  train is core-only, the never-seen chip is tested against ITS OWN benign +
  malware, and no core benign leaks into its negative/threshold set.
- **New** `test_core_restriction_keeps_exotic_out_of_every_fold_test` (proof of
  (a)): `CORE_CHIPS == ARCHS`; `_core_split` drops exotic rows; and the real fold
  builders (`loao_folds`, `leave_isa_family_out_folds`) run on the kept rows place
  no exotic chip in any train or test fold.
- **New** `test_never_seen_measures_exotic_chip_on_its_own_benign` (proof of (b)):
  a fixture with core chips + sh4 (its own benign + synthetic positives) is fed to
  `_never_seen`; the sh4 record reports `n_benign == 6`, `n_malware == 6`, and a
  non-NaN realised false-alarm rate — i.e. computed from sh4's own benign — for
  both PHYLAX and raw.
- **New** `test_never_seen_report_states_per_chip_false_alarm_and_notes`: drives
  `_report` (pure formatting, no model fit) with three hand-built records and
  asserts the real per-chip numbers render, the two honest notes appear, and the
  old blanket caveat is gone.
- `_tiny_benign(packages, archs=ARCHS)` gained an optional arch list so fixtures
  can include an exotic chip.

Note on test design: proving (a)/(b) and the report rendering was done with pure
helpers and a direct `_report` call rather than a second full `run_harness` run.
A full harness run is memory-heavy (LightGBM `histogram_pool_size`); with ~2 GB
free and a possible parallel run, adding a second end-to-end run made the suite
thrash/time out. The suite keeps exactly one full-harness run — the required
`test_run_harness_writes_report_with_all_tests_and_banner`.

## Commands run and results
All with `.\.venv\Scripts\python.exe` from the repo root `d:\Endeavors\Coding\Projects\Phylax`.

1. `-m py_compile phylax\evaluation.py tests\test_evaluation.py`
   → `PY_COMPILE OK`.
2. `-m pytest tests\test_evaluation.py -q -k "core_split or report_states or never_seen_chips_are_never"`
   → `3 passed, 10 deselected in 6.59s` (earlier run; test later renamed).
3. `-m pytest tests\test_evaluation.py -q -k "measures_exotic_chip_on_its_own_benign"`
   → `1 passed, 12 deselected in 5.24s`.
4. `-m pytest tests\test_evaluation.py -q -k "not writes_report_with_all_tests"`
   → `12 passed, 1 deselected, 2 warnings in 9.84s`.
5. `-m pytest "tests\test_evaluation.py::test_run_harness_writes_report_with_all_tests_and_banner" -q`
   → `1 passed in 39.55s` (the end-to-end harness test).
6. `-m pytest "tests/test_pipeline.py::test_package_never_executes_anything" -q`
   → `1 passed in 1.62s` (the no-exec scan over phylax/ — green).
7. `-m pytest tests\test_evaluation.py -q -k "core_restriction or report_states or never_seen or measures_exotic"`
   → `4 passed, 9 deselected in 5.68s` (after folding the fold-builder check into the (a) test).
8. `-m pytest -q`  (full suite, authoritative, final state)
   → `69 passed, 2 warnings in 164.75s (0:02:44)`.

The 2 warnings in runs 4 and 8 are a pre-existing sklearn `StratifiedGroupKFold`
"least populated class has only 4 members" message from
`test_random_labels_auroc_ci_includes_half`; not related to this change.

`phylax eval` CLI was deliberately NOT run (≈65 min, memory-heavy); the end-to-end
unit test is the end-to-end check, per the task instructions.
