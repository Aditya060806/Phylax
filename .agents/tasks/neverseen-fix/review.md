# Review — never-seen-chip fix

Verdict: **APPROVED**

Scope reviewed: `phylax/evaluation.py`, `tests/test_evaluation.py`, the report-prose
in `_report`, and the coder's recorded evidence in `.agents/tasks/neverseen-fix/summary.md`.
Per instructions I did not re-run pytest or `phylax eval`; I read the recorded command
results and spot-checked source.

## Requirement 1 — core (training) set is a fixed set
- `CORE_CHIPS = ("arm","mips","mipsel","ppc","x86","x86_64","aarch64")` (evaluation.py
  L41). Matches the task's required seven exactly; `tests/conftest.py::ARCHS` is identical,
  so `test_core_restriction_keeps_exotic_out_of_every_fold_test`'s `set(CORE_CHIPS)==set(ARCHS)`
  is a meaningful check.
- `_core_split(chips)` (L372-377) returns the core chips present plus the indices of their
  rows via `np.isin`. The old `core = sorted(set(fchips[fy==0]))` is gone (grep: no remaining
  occurrence in `phylax/`).
- In `_run` (L531-534) `core, core_idx = _core_split(_arrays(full_rows)[1])`, then
  `all_rows`/`Xp_all`/`Xr_all` are sliced to `core_idx` and the arrays are re-derived. Every
  fold-based test and the pruner, chip-blindness probe and examples are fed these restricted
  arrays; only `_never_seen` is passed the unrestricted `full_rows`/`Xp_full`/`Xr_full`
  (correct — it is the test that must see exotic chips). Verified each caller in `_run`.
  Consequence: any chip outside `CORE_CHIPS` (sh4/m68k/sparc, future) cannot reach training
  or any fold-based test.

## Requirement 2 — real per-chip false-alarm rate
- `never_seen_split(y, chips, core)` (L387-396): train = every core-chip row (benign +
  malware), test = every never-seen-chip row; returns `None` when no never-seen chip has data.
- `_never_seen(...)` (L634-669): fits PHYLAX (pruned, selected cols) and the raw-bytes
  baseline on core rows only, then per never-seen chip computes `thr = np.quantile(own_benign,
  0.99)`, detection = `(own_malware > thr).mean()`, realised false_alarm = `(own_benign >
  thr).mean()`. Detection is NaN when the chip has no malware; both NaN when it has no benign
  of its own (no per-chip threshold possible). The threshold is taken from the chip's own
  benign, not borrowed from core benign. Indexing of `scores[te]` against the per-chip masks
  is aligned (both over the test-row axis). The raw/PHYLAX matrix usage matches the
  established `run_test` pattern.
- Note (not a defect): with only a handful of own-benign programs the realised false-alarm
  column is typically 0.0% because the 99th-percentile threshold sits at/near the max benign
  score. This is the honest realised rate the task asked for and the prose labels it as such.

## Requirement 3 — report prose
- `_report` Never-seen section (L744-787): 7-column table
  `chip | benign | malware | PHYLAX detection@1%FPR | PHYLAX false-alarm | raw detection@1%FPR
  | raw false-alarm`. The blanket "not a true per-chip false-alarm measurement" caveat is
  removed from the generator. Per-chip honest notes are emitted for `n_benign==0` ("no clean
  programs of its own ... left unmeasured (n/a)") and `n_malware==0` ("clean program(s) but no
  malware imported yet ..."). A SELF-TEST note clarifies the detection column is plumbing while
  the false-alarm column is measured on real benign.

## Validation evidence
- `test_core_restriction_keeps_exotic_out_of_every_fold_test` proves (a): `_core_split` drops
  exotic rows and `loao_folds`/`leave_isa_family_out_folds` on the kept rows place no exotic
  chip in any train/test fold. Combined with the verified `_run` wiring, exotic chips cannot
  enter a fold.
- `test_never_seen_measures_exotic_chip_on_its_own_benign` proves (b): with core + sh4
  (its own 6 benign + synthetic positives), the sh4 record reports `n_benign==6`,
  `n_malware==6`, and non-NaN realised false-alarm for PHYLAX and raw — i.e. computed from
  sh4's own benign.
- `test_never_seen_report_states_per_chip_false_alarm_and_notes` checks rendered per-chip
  numbers, both honest notes, and absence of the old caveat.
- `test_never_seen_chips_are_never_trained_on` updated to the new split contract.
- Recorded results (summary.md): full `pytest -q` = 69 passed (2 pre-existing warnings from
  `test_random_labels_auroc_ci_includes_half`); `test_run_harness_writes_report_with_all_tests_and_banner`
  passed; `test_pipeline.py::test_package_never_executes_anything` passed.
- `FEATURE_VERSION` still `"v8"` (dataset.py L33); no `eval(`/`exec(`/`subprocess`/`Popen` in
  `phylax/evaluation.py` (grep: none), so the no-exec scan stays green; no feature-extraction
  or malware-script change.

## Non-blocking observation
`reports/eval.md` (a previously-generated SELF-TEST report, lines ~133-137) still carries the
old "NOT a true per-chip false-alarm measurement" prose and the old single-column table. It is
a generated artifact; the task explicitly forbade running `phylax eval`, so it cannot be
regenerated in this change and will refresh on the next real eval run. The prose-generating
code (the deliverable) is correct. Not a blocker.

## Conclusion
All three required changes are implemented correctly, the (a)/(b) proofs hold, the two named
required tests pass in the recorded evidence, and the non-functional constraints (v8 cache,
no-exec, no feature change) are satisfied. No blockers.
