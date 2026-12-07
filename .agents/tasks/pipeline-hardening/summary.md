# PHYLAX pipeline-hardening — integration summary

## Outcome
First integration pass (no `verdict.json` existed yet). All three FEATs were already
implemented and marked complete, so this pass ran the cross-FEAT integration checks to
confirm they compose with no seams or breakage between them. Every check passed as-is, so
**no code changes were required** in this pass. The working tree is left in place (this is
not a git repo; nothing was committed).

## What the three FEATs changed, and why
- **FEAT-001 — evaluation-harness honesty.** `phylax/evaluation.py`: `train_old_test_new_folds`
  is now family-stratified (each family split at its own `first_seen` median instead of one
  global median) so the train-old/test-new test stops being a family proxy; the `_run` caller
  passes `families`; the report's "Never-seen chips" section now states plainly that it measures
  detection only and is "not a true per-chip false-alarm measurement" because the 1% threshold is
  calibrated on core-chip clean data. Tests updated/added in `tests/test_evaluation.py`; optional
  `scripts/fetch_exotic_static.py` scaffold added (never run).
- **FEAT-002 — project scratch + unpack-then-scan.** New `scripts/scratch.py`
  (`project_scratch()` auto-cleaning dir under `<ROOT>/.scratch/`), new `phylax/scan.py`
  (`scan_sample`, lifted verbatim from `cli.cmd_scan` so CLI JSON is unchanged), new
  `scripts/scan_unpacked.py` (`scan_path` decompresses in `scripts/`, scans unpacked bytes),
  `cli.cmd_scan` refactored to call `scan.scan_sample`, `unpack_upx.py`/`import_bazaar.py`
  scratch moved off `%TEMP%`, `.scratch/` gitignored. Decompression stays in `scripts/` so the
  package never spawns a process.
- **FEAT-003 — label attribution + content-based near-copy grouping.** `phylax/neardup.py`
  gained a pure-Python `digest()` TLSH generator matching the existing `parse()`/`distances()`
  layout (no new dependency); new `phylax/family_sig.py` (bytes-only Mirai/Gafgyt/Mozi/Tsunami
  verifier used as label-QA, never a model feature); `scripts/import_bazaar.py` now unpacks once,
  groups near-copies on unpacked-content digests, and writes `label_qa.csv` that FLAGS (does not
  drop) tag/content disagreements.

## Integration verification run this pass (all green)
- **Full suite:** `.\.venv\Scripts\python.exe -m pytest -q` -> **66 passed**, 2 pre-existing
  sklearn harness warnings (~4 min). Includes `tests/test_pipeline.py::test_package_never_executes_anything`
  (no-exec gate over `phylax/*.py`) and `tests/test_evaluation.py::test_run_harness_writes_report_with_all_tests_and_banner`
  (end-to-end harness). Count = 50 baseline + 1 (FEAT-001) + 1 (FEAT-002) + 14 (FEAT-003).
- **End-to-end report:** `.\.venv\Scripts\python.exe -m phylax.cli eval --report reports\eval.md`
  ran to completion and regenerated `reports/eval.md`. The report keeps the SELF-TEST / PLUMBING
  banner, carries the family-stratified `## train-old/test-new` section, and contains the explicit
  limitation "not a true per-chip false-alarm measurement". (The run is heavy; under this machine's
  memory pressure it took ~65 min, but completed cleanly with no error. `run_harness` is seeded at
  1337 and FEAT-002/003 do not touch the eval path, so the output is deterministic.)
- **Invariants:** `FEATURE_VERSION` prints `v8`; `.cache/features/v8/` still holds **462** files.
  No feature extraction or cache was touched.
- **Cross-FEAT seams:** `scripts/import_bazaar.py` — the one file edited by both FEAT-002 and
  FEAT-003 — compiles and imports cleanly with `unpack` (FEAT-002 scratch), `family_sig` and
  `neardup.digest` (FEAT-003) all wired together; `scripts/scan_unpacked.py`, `phylax/scan.py`,
  `phylax/family_sig.py`, `scripts/scratch.py` all compile and import. No scratch leftovers under
  `<ROOT>/.scratch/`.

## Policy note
If the only way to satisfy a finding changes what the user sees or how the system behaves, do not make the change: call send_message with severity 'warning' describing the finding, the change, its user-visible effect, and any behavior-preserving alternative, and wait for the answer.
