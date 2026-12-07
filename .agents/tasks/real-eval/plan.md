# Implementation Plan: PHYLAX first real evaluation (MalwareBazaar)

Repo: `d:\Endeavors\Coding\Projects\Phylax` (Windows PowerShell 5.1, NOT a git repo: no git, no
commits, work in place). Interpreter: `.\.venv\Scripts\python.exe` (Python 3.12.10, LIEF 1.0.0,
sklearn 1.9.1, LightGBM 4.7.0, pyzipper 0.4.0, `tools\upx\upx.exe` = UPX 5.3.1).
Run directory (logs, helper scripts, evidence): `d:\Endeavors\Coding\Projects\Phylax\.agents\tasks\real-eval\` (below: `RUN`).

Order: harness fixes (items 1-6) and import/ingest fixes (items 7-10) are independent code
changes; the heavy runs come after both and strictly one at a time: parity proof (11), import
(12), feature build (13), single evaluation (14), write-up (15). Never run two of pytest, the
parity proof, the import, `phylax build` or `phylax eval` at the same time.

Hard rules for every item: never execute a sample (only `upx -d`, only from `scripts/`);
nothing under `phylax/` may contain the text `subprocess`, `os.system`, `os.exec`, `os.spawn`,
`Popen`, `eval(` or `exec(` (comments and docstrings included; the gate is
`tests/test_pipeline.py::test_package_never_executes_anything`); do not touch `phylax/features/`,
`phylax/lift.py` or `FEATURE_VERSION` ("v8"); do not delete `data/manifest.pre-malware.bak.csv`
or `data/manifest.after-first-import.bak.csv`; if any sample file disappears (Malwarebytes),
stop and report; never change security software.

---

## Decisions on the open points (evidence gathered in this step)

### 1. ELF type DYN without PT_INTERP: counted as programs when they are static-PIE
Evidence (first-import output, 527 locked files = 468 originals + 59 `__unpacked` twins, 520
distinct SHA256):
- 35 distinct files never reached the manifest: 31 ET_DYN without PT_INTERP and 4 ET_REL.
  (The other 7 of the brief's 42 are twins byte-identical to another selected original.)
- Of the 31 (28 originals + 3 twins): 28 carry `DT_FLAGS_1 & DF_1_PIE` (0x08000000), have
  PT_DYNAMIC, no DT_NEEDED, no DT_SONAME and a non-zero entry point: static-PIE executables. The
  other 3 are UPX-packed originals (aarch64 tsunami `73adcaa3…`, arm gafgyt `9e34ec1e…`, mips mirai
  `b9208f62…`): no PT_DYNAMIC at all, entry point inside the UPX stub; their unpacked twins are
  among the 28. aarch64 has 12 of the 31 files (11 originals + 1 twin).
- The 4 ET_REL files are mips Tsunami object files (`74a07162…`, `965d13e8…`, `a08e44f2…`,
  `d82ac9ed…`): no program headers, entry 0. Not programs; they stay excluded.
- Benign: every one of the 486 benign rows is ET_EXEC or has PT_INTERP. The only ET_DYN files
  without PT_INTERP under `samples/benign/` are 28 real shared libraries (lighttpd
  `mod_dirlisting.so`, `mod_h2.so`, `libnftables.so.1.1.0`, `libsetlbf.so`, on all 7 OpenWrt
  chips): all have PT_DYNAMIC, DT_NEEDED >= 1, entry point 0 and no DF_1_PIE.

Rule (in `phylax/dataset.py`): a file is a program if it is ET_EXEC, or has PT_INTERP, or is
ET_DYN and either has DF_1_PIE set or has no PT_DYNAMIC segment and a non-zero entry point (a
shared library cannot be loaded without PT_DYNAMIC). Everything else ET_DYN is "shared
library"; ET_REL is "relocatable object (ELF type REL), not a program"; ET_CORE/NONE get their
own reason. Effect: +31 malicious rows (aarch64 35 -> 47); no benign row changes, and a fresh
`phylax manifest add` over `samples/benign/` would admit no new file.

### 2. The `RuntimeError: bad cast`: parse from the bytes object
- The text "bad cast" is MSVC's `std::bad_cast` message; LIEF's binding layer throws it when
  converting a Python object to a C++ type fails. `list(data)` turns a 33.4 MB sample into a
  ~267 MB Python list that LIEF then converts element by element; at planning time the machine
  had 2.46 GB free and 27.5 of 31.7 GB commit in use. Two clean re-runs did not reproduce the
  error, which fits a resource-dependent failure, not a content bug. The root cause cannot be
  proven; the fix removes the list and the conversion.
- LIEF 1.0.0's signature is `parse(obj: str | io.IOBase | os.PathLike | bytes | list[int], ...)`.
  Checked here: bytes and list inputs give identical fingerprints on 14 files (7 rosetta builds,
  1 syscall_probe build, 6 malware files); LIEF copies the bytes (overwriting the source buffer
  after parsing leaves the Binary unchanged), so the caller's buffer lifetime does not matter;
  parsing a 775 KB file took 16 ms from a list and under 1 ms from bytes.
- Change: one helper `phylax.ingest.parse_elf(raw)` = `lief.ELF.parse(raw)` used by `ingest()`
  and `scripts/import_bazaar.py`; the two benign fetch scripts get the same one-token fix. Proof
  before any data is produced (item 11): parse fingerprints old vs new on every benign and malware
  file, and a full re-extraction of the 486 benign features into a scratch cache compared array by
  array with `.cache/features/v8/`. If any difference is caused by the parse change: STOP and report.
- The import stops before writing anything if a parse raises, so a transient failure can never
  silently drop a sample.

### 3. MalwareBazaar family labels and label QA: kept as evidence, nothing dropped or relabelled
Measured (first import, 468 originals): ok 190, mismatch 97, unclear 181.
- Dropping "unclear" (the user's original rule) would remove all 22 Mozi and 181 of 468 samples
  (39%). It would also bias the corpus toward samples whose plaintext strings are readable, which
  is the evidence PHYLAX's lead string features use, so the headline would be inflated.
- "Unclear" means the markers did not fire, not that the sample is not malware: 15 of 22 Mozi are
  UPX stubs that could not be unpacked; the 7 readable Mozi still show no marker (config not in
  plaintext). MalwareBazaar only hosts malware, so the detection label is not in question.
- The verifier is biased toward Gafgyt: its Gafgyt list includes PING, PONG, TCP, UDP and STD,
  words Tsunami/Kaiten IRC bots also carry, and the verdict is the family with the most distinct
  hits, so a Kaiten bot with those 5 words beats its 3 IRC markers. All 14 unpacked
  upx-tampered Tsunami samples are "mismatch". Relabelling by this verifier would add errors.
- Decision: every imported sample stays malicious; family of record = MalwareBazaar signature
  (Kaiten folded into tsunami, as selection did); QA verdicts are written to `label_qa.csv` and
  `import_log.csv`, reported in the write-up, never used by the model or the splits. The write-up
  must say plainly that the "drop unclear" rule was not applied, why, and what applying it would
  cost (no Mozi; a second evaluation run). Family-dependent tests (held-out-family,
  train-old/test-new) are reported with this label-noise caveat.

### 4. The failed unpacks: no custom unpacker; keep them packed-only and log the reason
- Correct counts (first import): 79 packed originals (45 upx, 34 upx-tampered), 59 unpacked,
  20 failed, 52 new twin rows (7 twins equal another selected original). The brief's "52 twins /
  24 failed" computed 76 - 52: 76 packed manifest rows excludes the 3 dropped UPX static-PIE
  originals, and 52 excludes the 7 duplicate twins.
- The 20 failures: 15 Mozi and 2 Mirai (`2b5950851c…` mips, `154466006b…` mipsel) are
  upx-tampered with p_info sizes zeroed AND no PackHeader anywhere ("UPX!" occurs once, in
  l_info; the file tail is compressed data or zeros), so `repair_upx` has no size to restore and
  `upx -d` cannot unpack. 3 Gafgyt (`8a747bf30e…`, `c5b2162416…` aarch64, `29a83b42da…` x86_64)
  have intact UPX 4/5 headers (format version 14, LZMA, PackHeader present) and were still
  refused; upx's message was not logged.
- Rebuilding a missing PackHeader means re-deriving sizes, checksums and filter from the
  compressed stream, which is writing a UPX decompressor: out of scope and risky. Decision: keep
  them as packed-only rows (user rule: keep packed samples), log upx's own message per sample in
  `import_log.csv`, and report them as a limitation (scored on the UPX stub; their content is
  invisible to grouping and label QA).

### 5. Found during exploration: near-copies across families must share a group
Clustering all samples together (TLSH <= 50 on unpacked-content digests) gives 386 groups
instead of 409. 19 groups (59 samples) mix MalwareBazaar families (for example 7 mipsel samples
tagged 4 Mirai + 3 Gafgyt, all QA-unclear). With per-family clustering those near-copies can sit
on opposite sides of every package-grouped split, which breaks the user's rule that one bot must
not straddle splits. Decision: cluster across families; group ids become `mb-gNNN`; family stays
per row; `held_out_family_folds` keeps a near-copy group on one side (item 3).

### 6. Found during exploration: harness defects against the user's evaluation rules
- "Settings tuned only inside training chips": `_run` fits the chip-leak pruner once on ALL
  core benign (`phylax/evaluation.py` L537-541), including the held-out chip of every LOAO fold.
  The original harness design said "fit on each split's training rows only". Measured: fitted
  without arm it drops 4 columns, with all 7 chips 1 column (3 differ). Fix: fit inside every
  fold on that fold's training benign. Cost: about 56 s per fit, 28 fits, about +26 min of
  evaluation time.
- "Every test reports detection@1%FPR AND AUROC with 95% CIs": the never-seen test reports
  detection and false-alarm only. Fix: add per-chip AUROC and both CIs.
- Static-only test: positives include dynamic malware (about 37 core rows) against static-only
  benign, so linkage can separate them. Fix: static malware against static benign.
- Held-out-family: training keeps positives that share a near-copy group with the held-out
  family. With item 5 that is visible as group overlap. Fix: drop them from that fold's training.
- `phylax build` prints only the first 10 failures; the brief requires every failure listed.

Reviewed and kept: the orchestrator's pyzipper edit (`pyzipper.AESZipFile`, one-member check,
`pwd=b"infected"`, `pyzipper` in the `dev` extra) is correct. One behaviour changes in item 9: a
missing ZIP now stops the import instead of being skipped.

Expected result of the regenerated import, projected from the first-import files (a sanity
check, not a target): 516 malicious rows = 464 originals + 52 twins; arm 73, mips 42, mipsel 85,
ppc 58, x86 62, x86_64 77, aarch64 47, sh4 25, m68k 25, sparc 22; packed none 437, upx 45,
upx-tampered 34; excluded 11 unsupported 64-bit (8 PPC64, 3 SPARC V9) + 4 ET_REL.

---

## Plan

### A. Evaluation-harness fixes (`phylax/evaluation.py`, `phylax/cli.py`)

- [ ] 1. Fit the chip-leak pruner inside every fold.
      In `_pool_folds` add keywords `prune: bool = False, dropped: list | None = None`. When
      `prune` is set, for each fold take `ben = tr[np.asarray(y_eval)[tr] == 0]`; if `ben` is
      non-empty and holds >= 2 chips, fit `ChipLeakPruner().fit(X[ben], chips[ben], seed=seed)`
      and transform `X[tr]` and `X[te]`; otherwise keep all columns. Append each fold's
      `n_dropped` (0 when skipped) to `dropped`. The default (`prune=False`) behaves exactly as
      today, so `select_blocks` and existing tests are unchanged. In `_run`, keep the one global
      pruner (fit on all core benign) only for `_never_seen`, `_chip_blindness`, `_examples` and
      the summary. `run_test` passes `Xp_sel` (not `Xp_pruned`) with `prune=True,
      dropped=fold_dropped` for PHYLAX; the raw baseline stays unpruned. Pass `fold_dropped` to
      `_report` (new keyword `fold_dropped=None` after `never_seen`). The model card says pruning
      is fitted inside every fold on that fold's training benign only (min to max columns dropped
      over N folds) and gives the global count for never-seen, examples and chip-blindness. Fix
      the `[eval]` print text.
      Files: phylax/evaluation.py
      Verify: `.\.venv\Scripts\python.exe -m pytest tests\test_evaluation.py -q`; the new spy
      test (item 6, T1) shows that no LOAO fold's pruner sees its test chip.

- [ ] 2. Make static-only compare static with static: in `static_only_folds`, positives become
      `(y == 1) & (linkage == "static")`. Update the docstring and the report description
      (L586): "static malware against static benign only, so linkage cannot separate them."
      Files: phylax/evaluation.py
      Verify: same pytest command; T2 passes (it fails on today's code).

- [ ] 3. Make held-out-family group-aware. In `held_out_family_folds`, for family `fam`:
      `test_pos` = positives of `fam`; `held = set(groups[test_pos].tolist())`; training
      positives = positives of other families whose group is not in `held` (list comprehension,
      as in `packed_unpacked_folds`). The benign split is unchanged. Update the docstring.
      Files: phylax/evaluation.py
      Verify: same pytest command; T3 passes (it fails on today's code) and
      `test_split_builders_group_disjoint` still passes.

- [ ] 4. Report never-seen AUROC and 95% CIs. Add a module-level metric
      `own_threshold_detection(y, s, q=0.99)`: the share of positives scoring above the q-quantile
      of the same set's negatives, NaN if either class is empty. That is today's point estimate.
      `_never_seen(..., n_est, n_boot=2000)`: per chip with both classes, add
      `rec["phylax_ci"]` = `bootstrap_ci(yc, sc, own_threshold_detection, n=n_boot, seed=seed)`,
      `rec["phylax_auroc"]` = `(auroc(yc, sc), bootstrap_ci(yc, sc, auroc, n=n_boot, seed=seed))`,
      and the same `raw_ci`/`raw_auroc`; NaN tuples when a class is missing. Keep
      `rec["phylax"]`/`rec["raw"]` = `(detection, false_alarm)` unchanged. `_run` passes `n_boot`.
      In `_report`, keep the first 7 columns of the never-seen table byte for byte and append 4:
      `PHYLAX detection 95% CI | PHYLAX AUROC [95% CI] | raw-bytes detection 95% CI | raw-bytes
      AUROC [95% CI]` (detection CI as `[lo%, hi%]` via `_pct`, AUROC as `_m` + `_ci`). Read them
      with `rec.get(...)` and NaN defaults so records without them render n/a. Add one sentence:
      CIs are 2000 bootstrap resamples of that chip's own benign and malware, stratified by label;
      with n clean programs the false-alarm rate moves in steps of 1/n.
      Files: phylax/evaluation.py
      Verify: same pytest command; existing `test_never_seen_report_states_per_chip_false_alarm_and_notes`
      and `test_never_seen_measures_exotic_chip_on_its_own_benign` pass unchanged; T4 passes.

- [ ] 5. `phylax build` lists every failure: in `cmd_build` replace the first-10 loop with
      `for sha, err in sorted(errors.items()): print(f"  failed {sha}: {err}")`.
      Files: phylax/cli.py
      Verify: T6 passes.

- [ ] 6. Tests for items 1-5, in `tests/test_evaluation.py` (TINY config, `_tiny_benign`,
      `_builder_arrays`) and a new `tests/test_cli.py`:
      - T1 `test_fold_pruning_never_sees_test_rows`: monkeypatch `evaluation.ChipLeakPruner`
        with a subclass that records the chip set passed to `fit`. Run `_pool_folds(...,
        prune=True, dropped=log)` over `loao_folds` on tiny benign + `synthetic_self_test_set`
        positives restricted to the lead columns. Assert one fit per fold, each fit's chips ==
        the fold's training-benign chips, no overlap with the test chip, `len(log) == len(folds)`.
      - T2 `test_static_only_uses_static_rows_on_both_sides`: every row in every fold has
        linkage "static", and both classes occur.
      - T3 `test_held_out_family_keeps_mixed_family_groups_on_one_side`: `_builder_arrays` with
        rows 14 (synth-beta) and 15 (synth-alpha) given the same group "mix"; train and test
        groups are disjoint in every fold.
      - T4 `test_never_seen_reports_auroc_and_cis`: reuse the sh4 fixture of test (9) and call
        `_never_seen(..., TINY, 1337, 30, n_boot=200)`. Check that the AUROC is in [0, 1] and inside
        its CI, that `phylax_ci`, `raw_ci` and `raw_auroc` are present, and that `_report(...,
        never_seen=recs)` contains the header `PHYLAX AUROC [95% CI]` and a `| sh4 | 6 | 6 |` row.
      - T5 `test_run_harness_real_mode_reports_every_test`: tiny benign on ARCHS + ["sh4"] (10
        packages per chip) plus `synthetic_self_test_set` positives re-sourced as
        "malwarebazaar", with pairs of rows sharing a package across families. Run
        `run_harness(..., n_estimators=30, n_boot=100)`. The report has no "SELF-TEST", has every
        test heading, "Never-seen chips" and the AUROC column; the summary has no "SELF-TEST".
        This is the only REAL-mode end-to-end check before the single run.
      - T6 (`tests/test_cli.py`) `test_build_lists_every_failure`: monkeypatch
        `phylax.dataset.read_manifest` (-> []), `featurize` (-> 12 errors) and `load_matrices`
        (-> empty CSR matrices). Run `cli.main(["build", "--workers", "1"])`; 12 "failed" lines
        are printed.
      Files: tests/test_evaluation.py, tests/test_cli.py (new)
      Verify: `.\.venv\Scripts\python.exe -m pytest tests\test_evaluation.py tests\test_cli.py tests\test_model.py -q`
      and `.\.venv\Scripts\python.exe -m pytest tests\test_pipeline.py::test_package_never_executes_anything -q` pass.

### B. Import/ingest fixes (`phylax/ingest.py`, `phylax/dataset.py`, `scripts/`)

- [ ] 7. Parse ELF from bytes. In `phylax/ingest.py` add `parse_elf(raw: bytes) ->
      lief.ELF.Binary | None` returning `lief.ELF.parse(raw)`. Its docstring gives the reason
      (decision 2). `ingest()` L57 uses it. In `scripts/fetch_debian_static.py` (L88) and
      `scripts/fetch_exotic_static.py` (L125): `lief.ELF.parse(list(b))` -> `lief.ELF.parse(bytes(b))`.
      Files: phylax/ingest.py, scripts/fetch_debian_static.py, scripts/fetch_exotic_static.py
      Verify: `.\.venv\Scripts\python.exe -m pytest tests\test_pipeline.py tests\test_dataset.py -q`
      passes, plus `.\.venv\Scripts\python.exe -m py_compile scripts\fetch_debian_static.py scripts\fetch_exotic_static.py`.

- [ ] 8. Program classification and a per-file row builder in `phylax/dataset.py`:
      - `DF_1_PIE = 0x08000000` and `non_program_reason(binary) -> str | None` implementing
        decision 1's rule with LIEF 1.0 calls verified here:
        `binary.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)` (entry or None, `.value`),
        `binary.has(lief.ELF.Segment.TYPE.DYNAMIC)`, `binary.entrypoint`, `binary.has_interpreter`,
        `binary.header.file_type` (members CORE, DYN, EXEC, NONE, REL).
        `is_executable(sample)` becomes `non_program_reason(sample.binary) is None`.
      - `row_from_file(p, label, source, root=".", family="", approval_ref="", collected="") ->
        tuple[Row | None, str | None]`: validates the label and the malicious approval like
        `scan_dir` does, returns `(None, NOT_ELF)` for non-ELF files, `(None, str(e))` when
        reading or `ingest` fails, `(None, reason)` for non-programs, else the Row that
        `scan_dir` builds today (`collected` defaults to today).
      - `scan_dir` loops over files and calls `row_from_file`: NOT_ELF is skipped silently as
        today, other reasons are appended as `f"{p.name}: {reason}"`. Same rows as today; for
        non-programs the message now names the real reason.
      Files: phylax/dataset.py
      Verify: `.\.venv\Scripts\python.exe -m pytest tests\test_dataset.py tests\test_packing.py -q` passes.

- [ ] 9. Rework `scripts/import_bazaar.py` (keep the module names `unpack`, `GROUP_DISTANCE` = 50,
      `PASSWORD`, `MANIFEST`, `lock_write`; `tests/test_neardup.py` uses `unpack` and
      `GROUP_DISTANCE`):
      a. `main(argv=None)` plus a `--manifest` option (default `MANIFEST`).
      b. Read loop over provenance rows with status "ok", sorted by sha256. A missing or locked
         ZIP (`FileNotFoundError`/`PermissionError`) stops the run with exit code 1 before
         anything is written, listing the samples ("antivirus quarantine? stop and report").
         Deterministic content problems become exclusions with a reason: `zip has N files
         (expected 1)`, `unreadable zip: <ExcType>`, `not an ELF`, `hash mismatch`.
         `parse_elf(data)` raising stops the run (exit 1, nothing written, sha and exception
         printed); `None` -> `not a parseable ELF`; `archs.detect` ValueError -> its message
         (e.g. `unsupported architecture: ARCH.PPC64 (64-bit)`);
         `dataset.non_program_reason(binary)` -> that reason.
      c. `unpack_with_status(upx, data) -> (bytes | None, str)`: "not packed", "no upx", "ok",
         `failed: <last line of upx stderr/stdout>`, "failed: timeout", "failed: output still
         looks packed". `unpack()` stays a wrapper returning only the bytes. A twin is kept only
         if it parses, is a program and has the original's chip; otherwise it is logged and
         dropped while the original stays.
      d. Grouping: `group_names(digests) -> ["mb-g%03d" % c for c in neardup.cluster(digests,
         GROUP_DISTANCE)]` over ALL imported samples at once (sorted by sha). Digest = unpacked
         bytes, else raw bytes, else MalwareBazaar's TLSH (as today).
      e. Label QA as today (unpacked bytes when available), `label_qa.csv` columns unchanged,
         rows for imported samples sorted by sha.
      f. Outputs: original -> `<out>/<chip>/<group>__<sha>.bin.locked`; twin ->
         `<group>__<sha>__unpacked.bin.locked`, written only if its SHA256 is neither a selected
         original (original metadata wins) nor an earlier twin; duplicates are logged ("identical
         to selected original <sha>" / "identical to twin of <sha>"). Before writing anything,
         compare the expected file set with the `*.bin.locked` files already under `<out>`: a
         stray file, or an expected file with different bytes, stops the run (exit 1, nothing
         written). `lock_write` writes missing files read-only and leaves identical ones alone.
      g. Rows: for every written file call `dataset.row_from_file(path, "malicious",
         "malwarebazaar", root=ROOT, family=<MB family>, approval_ref=<provenance
         approval_ref>, collected=<provenance downloaded_at[:10]>)`, then set
         `first_seen=first_seen[:10]` and `package=group`. Twins carry their original's
         metadata. A missing approval_ref or downloaded_at stops the run. A file classified as a
         program that `row_from_file` rejects stops the run (inconsistency).
      h. Manifest: `keep = [r for r in read_manifest(path) if r.source != "malwarebazaar"]`; a
         new row whose sha256 is already in `keep` stops the run; `write_manifest(path, keep + rows)`.
         Re-running replaces the import's own rows and leaves every other row untouched (the
         benign round trip through read/write was checked lossless here).
      i. `import_log.csv` in `<out>`, one row per provenance sample sorted by sha256, no
         timestamps. Columns: sha256, mb_family, signature, first_seen, chip, status
         (imported|excluded), reason, packed, unpack, unpacked_sha256, twin, group,
         qa_agreement, qa_family.
      j. Console summary: samples read/imported/excluded by reason, unpack outcomes by (family,
         packer, status), groups (count, multi-family groups), chip x family table, rows
         added/replaced. Update the module docstring to describe all of the above.
      Files: scripts/import_bazaar.py
      Verify: item 10's tests.

- [ ] 10. Tests for items 7-9, then the full suite.
      `tests/test_dataset.py`:
      - T7 `test_parse_elf_matches_list_parse` (bins): for every `samples/benign_bin/*.elf` the
        fingerprint of `parse_elf(raw)` equals that of `lief.ELF.parse(list(raw))`. Fingerprint:
        header file_type/machine/class/data/entrypoint; has_interpreter; sections (name, type,
        flags, vaddr, size, offset, sha of content); segments (type, flags, vaddr, file_offset,
        physical_size, virtual_size, sha of content); symtab and dynamic symbols (name, value,
        size, type, shndx, other); `symbols` names; imported function names; exported (name,
        address); dynamic entries (tag, value); for each executable section the sha of
        `get_content_from_virtual_address(vaddr, size)`. Keep each Binary in a local variable
        while iterating: sub-objects of a temporary Binary dangle (seen here).
      - T8 `test_program_classification`: synthetic ELF64 x86_64 builder (struct; PT_LOAD,
        optional PT_DYNAMIC with DT_FLAGS_1 + DT_NULL, optional PT_INTERP; LIEF parses these, as
        checked here). Expect EXEC -> None; DYN + DF_1_PIE -> None; DYN + PT_DYNAMIC +
        DF_1_NOW + entry 0 -> "shared library"; DYN without PT_DYNAMIC + entry 0x1000 -> None;
        REL -> reason containing "relocatable"; DYN + PT_INTERP -> None.
      - T9 `test_benign_rows_and_libraries_keep_their_class`: every benign row of
        `data/manifest.csv` whose file exists -> None; every `samples/benign/openwrt/*/*.so*` ->
        "shared library" (skip when the corpus is absent).
      - T10 `test_row_from_file_agrees_with_scan_dir` (bins).
      New `tests/test_import_bazaar.py`: work inside `scripts/scratch.project_scratch()` (under
      ROOT, so `relpath` works; `tmp_path` is on C: and the repo on D:). Use AES ZIPs written
      with `pyzipper.AESZipFile(..., "w", compression=pyzipper.ZIP_DEFLATED,
      encryption=pyzipper.WZ_AES)` + `setpassword(b"infected")`, a provenance.csv with absolute
      `zip_path`, and `main(["--zips", ..., "--out", ..., "--manifest", ..., "--upx", <missing path>])`:
      - T11 `test_import_end_to_end_is_reproducible`: samples = syscall_probe-arm.elf (mirai),
        syscall_probe-x86_64.elf (tsunami), the same x86_64 file with one `.text` byte flipped
        (gafgyt), a synthetic static-PIE (mozi), a synthetic ET_REL and a synthetic ELF64
        PPC64 (e_machine 21). The pre-seeded manifest holds one benign row and one stale
        "malwarebazaar" row. Expect: 4 malicious rows with the provenance approval_ref,
        collected = download date, family and first_seen; the two x86_64 near-copies share one
        `mb-gNNN` package with different families; REL and PPC64 excluded in import_log.csv with
        their reasons; the stale row gone and the benign row identical; exactly 4 read-only
        `*.bin.locked` files. A second run leaves the manifest, import_log.csv and label_qa.csv
        byte-identical. A stray `*.bin.locked` makes `main` raise SystemExit and leaves the
        manifest untouched. A missing ZIP (fresh out dir) raises SystemExit and writes nothing.
      - T12 `test_unpack_with_status_reports_why`: not packed -> "not packed"; a benign
        `samples/benign/upx/**/*__upx` with upx None -> "no upx"; with upx -> "ok"; the same file
        minus its last 64 bytes -> starts with "failed". Skip when upx or the file is absent.
      - T13 `test_twin_identical_to_selected_original_keeps_original_metadata`: a benign UPX file
        and its original (from the benign manifest rows) as two provenance samples with different
        families and dates. The original's row keeps its own family/first_seen, both share one
        group, and the log says "identical to selected original". Skip without upx.
      Files: tests/test_dataset.py, tests/test_import_bazaar.py (new)
      Verify: `.\.venv\Scripts\python.exe -m pytest tests\test_dataset.py tests\test_import_bazaar.py tests\test_neardup.py tests\test_packing.py -q`,
      then `.\.venv\Scripts\python.exe -m pytest -q` (69 before this task + new, all pass).

### C. Heavy runs, one at a time

- [ ] 11. Parse/feature parity proof (after item 10; alone; about 25-40 min). Write
      `RUN\parity_check.py` (outside the repo):
      (1) fingerprints (T7's fields), old `lief.ELF.parse(list(raw))` vs new `parse_elf(raw)`,
      for every benign manifest path and every `samples/malicious/bazaar_elf*/**/*.bin.locked`
      (deduplicated by sha). Record equal / differ / old-failed(<exc>) / new-failed(<exc>).
      (2) `dataset.featurize(benign_rows, root=ROOT, cache=RUN/"parity-cache", workers=2)`, then
      for each sha `np.array_equal` on pc, pv, rc, rv and stats (and dtypes) against
      `.cache/features/v8/<sha>.npz`.
      (3) for any mismatch, re-extract that file in-process with `parse_elf` monkeypatched to the
      list form and classify it: old also differs = nondeterminism; old matches = parse change.
      (4) recheck the 486 `.npz` hashes against `RUN\benign_npz_sha256.txt`.
      Write `RUN\parity_report.json` and exit 1 on: any fingerprint difference where both
      methods parsed, any new-method failure, any mismatch due to the parse change, or any cache
      hash change. `if __name__ == "__main__":` guard (process pool on Windows).
      Command (tool `run_in_background`, cwd = repo). All logged commands in this plan use
      `cmd /c` redirection, because PowerShell 5.1's `>` writes UTF-16 files:
      `cmd /c ".venv\Scripts\python.exe -u .agents\tasks\real-eval\parity_check.py > .agents\tasks\real-eval\parity.out.log 2> .agents\tasks\real-eval\parity.err.log"; "exit=$LASTEXITCODE end=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\parity.exit`
      Verify: `parity.exit` says exit=0 and parity_report.json shows 486/486 feature-identical,
      0 fingerprint differences, 486/486 cache hashes unchanged. On a parse-caused difference: STOP
      and report (send_message warning); do not import.

- [ ] 12. Regenerate the malicious manifest rows with the repo's import code (alone; about
      5-10 min). Exact commands from the repo root:
      ```powershell
      Set-Location d:\Endeavors\Coding\Projects\Phylax
      Test-Path tools\upx\upx.exe                                                  # True
      (Get-ChildItem samples\malicious\bazaar -Recurse -Filter *.zip).Count        # 479
      (Get-FileHash data\manifest.csv).Hash -eq (Get-FileHash data\manifest.after-first-import.bak.csv).Hash   # True
      Get-Process python -ErrorAction SilentlyContinue                             # nothing running
      Rename-Item samples\malicious\bazaar_elf bazaar_elf.first-import.bak         # keep the first import's output, do not delete
      cmd /c ".venv\Scripts\python.exe -I -u scripts\import_bazaar.py > .agents\tasks\real-eval\import.out.log 2> .agents\tasks\real-eval\import.err.log"; "exit=$LASTEXITCODE"
      .\.venv\Scripts\python.exe .agents\tasks\real-eval\verify_manifest.py; "exit=$LASTEXITCODE"
      $f = 'data\manifest.csv','samples\malicious\bazaar_elf\label_qa.csv','samples\malicious\bazaar_elf\import_log.csv'
      $before = (Get-FileHash $f).Hash; $n1 = (Get-ChildItem samples\malicious\bazaar_elf -Recurse -File).Count
      cmd /c ".venv\Scripts\python.exe -I -u scripts\import_bazaar.py > .agents\tasks\real-eval\import2.out.log 2> .agents\tasks\real-eval\import2.err.log"; "exit=$LASTEXITCODE"
      $after = (Get-FileHash $f).Hash; $n2 = (Get-ChildItem samples\malicious\bazaar_elf -Recurse -File).Count
      "idempotent: $($null -eq (Compare-Object $before $after) -and $n1 -eq $n2)"
      ```
      If the rename fails or any ZIP is missing, stop and report. `RUN\verify_manifest.py` (outside
      the repo) exits 1 on any failed check, prints the composition tables the write-up needs, and
      writes the same text itself, in UTF-8, to `RUN\verify_manifest.out.txt`.
      Checks:
      - benign rows of `data/manifest.csv` equal `data/manifest.pre-malware.bak.csv` as dicts
        keyed by sha256;
      - every malicious row: source "malwarebazaar"; approval_ref exactly `self-sourced from
        MalwareBazaar, approved by Aditya Pandey, 2026-12-06`; family in {mirai, gafgyt, mozi,
        tsunami}; first_seen YYYY-MM-DD; collected 2026-12-06; package `^mb-g\d{3}$`; the file
        exists under `samples/malicious/bazaar_elf/<chip>/`; its SHA256 equals the row; chip ==
        `archs.detect(parse_elf(bytes)).name`; `non_program_reason` is None; no duplicate sha;
      - every `*.bin.locked` under `samples/malicious/bazaar_elf` belongs to exactly one row;
      - import_log.csv has 479 rows; imported + excluded = 479; malicious rows = imported +
        written twins.
      Tables printed: chip x family; chip x packed (none/upx/upx-tampered) with twins; dynamic
      count; groups (count, size histogram, multi-family groups); exclusions by reason; unpack
      outcomes by (family, packer, status). As information, also compare the new locked-file
      SHA256 set with the first import's set minus the 4 ET_REL files.
      Verify: import exit=0 both times, verify_manifest exit=0, "idempotent: True". Counts close
      to the projection above; explain any difference in the FEAT findings.

- [ ] 13. README: replace the "Import" bullet (L65-67) with: chip from the ELF header; programs
      only (static-PIE included; relocatable objects, shared libraries and 64-bit PPC64/SPARC V9
      excluded and logged); near-copies (TLSH <= 50 on unpacked content, across families) share
      one group that every split respects; UPX samples get an unpacked twin in the same group
      (failures logged with upx's message); re-running replaces the MalwareBazaar rows and leaves
      the rest untouched; rows carry family, `first_seen`, the download date as `collected` and
      the approval reference; `import_log.csv` and `label_qa.csv` record every decision. The
      status table is updated by the write-up (item 15).
      Files: README.md
      Verify: read back the section.

- [ ] 14a. Feature build (later workflow step; alone; about 20-40 min). Preflight: no python
      process running; free RAM >= 2 GB; `RUN\verify_manifest.py` exit 0 (all sample files
      still present). Command (tool `run_in_background`, cwd = repo; poll the log and the exit
      file every 5-10 min with short calls):
      `cmd /c ".venv\Scripts\python.exe -u -m phylax.cli build --workers 2 > .agents\tasks\real-eval\build.out.log 2> .agents\tasks\real-eval\build.err.log"; "exit=$LASTEXITCODE end=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\build.exit`
      Afterwards: list every manifest row without `.cache/features/v8/<sha>.npz` and match it to
      its `failed <sha>: <error>` line (the build now prints all of them); recheck the 486 benign
      `.npz` hashes against `RUN\benign_npz_sha256.txt` (all equal). A failure is listed with its
      reason in `RUN\build_failures.md`, not hidden; re-run the build once only if the error looks
      transient (MemoryError, "bad cast").

- [ ] 14b. Single full evaluation (later workflow step; alone; about 1.5-3 h). Preflight: build
      finished; no python, pytest or phylax process running; free physical RAM >= 3.0 GB and free
      commit (`FreeVirtualMemory`) >= 4.0 GB from `Get-CimInstance Win32_OperatingSystem`.
      Otherwise send_message (warning) to the orchestrator and wait; do not start. Command (tool
      `run_in_background`, cwd = repo):
      `cmd /c ".venv\Scripts\python.exe -u -m phylax.cli eval > .agents\tasks\real-eval\eval.out.log 2> .agents\tasks\real-eval\eval.err.log"; "exit=$LASTEXITCODE end=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\eval.exit`
      Record the start time. Poll every 5-10 min with short read-only calls; start nothing heavy.
      Checks after exit=0: `reports\eval.md` has no "SELF-TEST"; it has the headings LOAO,
      leave-one-ISA-family-out, static-only, held-out-family, train-old/test-new,
      packed-vs-unpacked, random-labels, Never-seen chips (rows sh4, m68k, sparc with numeric
      AUROC), Calibration, chip-blindness and Example reasons; no "manifest rows have no cached
      features" warning beyond the listed build failures. Random-labels: the AUROC 95% CI of BOTH
      PHYLAX and raw-bytes must contain 0.5. If not: stop, investigate (shuffled labels,
      groups, pruning) and report a leak instead of results. If the run crashes: stop and report;
      no re-run without the orchestrator's approval.

- [ ] 15. Write-up (later workflow loop): `reports/week4_results.md`, the README status row
      "4-5" (-> done, first real results in `reports/week4_results.md`, full numbers
      `reports/eval.md`) and `RUN\summary.md`. Contents below.

---

## What the write-up must contain (`reports/week4_results.md`, plain English, in the style of `reports/week3_findings.md`)
1. Headline: LOAO detection@1%FPR and AUROC with 95% CIs, PHYLAX vs raw bytes, in one or two
   sentences, plus a one-line never-seen summary. Every number copied exactly from `reports/eval.md`.
2. Data: benign 486 (66 per core chip, 8 per never-seen chip; sources); malicious rows chip x
   family, chip x packed state (packed originals upx/upx-tampered, unpacked twins, never packed),
   static/dynamic, near-copy groups (count, sizes, groups mixing families); first_seen range per
   family and the share from 2026; the MalwareBazaar limit (newest 1,000 per family).
3. Every exclusion with counts and reasons: 11 unsupported 64-bit (8 PPC64, 3 SPARC V9, by
   family), 4 relocatable objects, twins identical to another selected original (not
   double-counted), unpack failures (kept packed-only, upx's message per sample), any build
   failure; state that nothing was dropped for label QA and no sample file went missing.
4. Decisions 1-6 above with their evidence, including the harness fixes made before the single
   run and why, the first untracked import being superseded (+31 static-PIE rows, global groups,
   collected = download date), and the parity proof result.
5. Label QA: ok/mismatch/unclear by family and the confusion table from the final import; the
   verifier's Gafgyt bias; how QA was used (evidence only); the "drop unclear" rule not applied,
   with its cost.
6. Results: every test's PHYLAX vs raw-bytes table (detection@1%FPR [CI], AUROC [CI]); the
   never-seen per-chip table; calibration; chip-blindness; random-labels at chance; what each
   means in plain words.
7. Limitations, honestly: date spread (mostly 2026), so train-old/test-new spans months; unpack
   failures (15 of 22 Mozi are stubs); 8 clean programs per never-seen chip, so the false-alarm
   rate moves in steps of 12.5% and the threshold is near the highest benign score; no benign
   static-PIE in the corpus while malware has 31 (a possible shortcut, bounded by that share);
   dynamic malware is rare; MalwareBazaar label noise makes held-out-family optimistic to an
   unknown degree; CIs resample rows, not near-copy groups, so they are somewhat narrow;
   detection@1%FPR sets its threshold on the test benign (the ROC operating point); the
   chip-blindness "after pruning" figure is in-sample; the ablation is reported, not used; one
   run, seed 1337; no sample was ever executed.
8. How to reproduce: the exact commands of items 12, 14a and 14b.

`RUN\summary.md` (short): what ran and when, durations, test count, outcomes, code files
changed, data artifacts and backups kept (`data/manifest.pre-malware.bak.csv`,
`data/manifest.after-first-import.bak.csv`, `samples/malicious/bazaar_elf.first-import.bak/`,
which the user may delete), and the decisions the user may want to revisit ("drop unclear" not
applied, static-PIE admitted, grouping across families).

---

## Digest

Verified today, before any change: `.\.venv\Scripts\python.exe -m pytest -q` -> 69 passed, 2
warnings (sklearn "least populated class", from `test_random_labels_auroc_ci_includes_half`) in
87 s. There is no compile step (editable install). Baseline copies of `phylax/`, `scripts/`,
`tests/`, `pyproject.toml` and `README.md` in `RUN\baseline\` are identical to the tree now.
`.cache/features/v8/` holds exactly the 486 benign `.npz` and all match `RUN\benign_npz_sha256.txt`.
`data/manifest.csv` == `data/manifest.after-first-import.bak.csv` (971 rows); its 486 benign
rows equal `data/manifest.pre-malware.bak.csv`.

- `phylax/evaluation.py`
  - `static_only_folds(y, groups, linkage, seed, n_splits=5)` L162-167: `sub` = static benign + all positives -> static positives. Test: `test_split_builders_group_disjoint` (still passes), new T2.
  - `held_out_family_folds(y, groups, families, seed)` L170-187: the training positives at L184 ignore groups -> exclude groups of the held-out family. Tests: `test_split_builders_group_disjoint`, new T3.
  - `_pool_folds(X, folds, y_eval, chips, groups, *, cfg, seed, n_est=300)` L361-373: add `prune=False, dropped=None`. Callers: `select_blocks` L418+ (unchanged), `run_test` L544-549, `test_random_labels_auroc_ci_includes_half`. New T1.
  - `_run` L537-549: global pruner `ChipLeakPruner().fit(Xp_all[benign_idx][:, chosen_cols], ...)`, `Xp_pruned`, `run_test`; L568 `_never_seen(...)` call (add `n_boot`); L579-599 `_report(...)` call and test descriptions (L586 static-only text); L601 `_summary` (keep). Tests: `test_run_harness_writes_report_with_all_tests_and_banner` (SELF-TEST), new T5 (REAL).
  - `_never_seen(full_rows, Xp_full, Xr_full, core, chosen_cols, pruner, cfg, seed, n_est)` L635-673: returns `{chip, n_benign, n_malware, phylax:(det, far), raw:(det, far)}`; add CI/AUROC keys. Tests: `test_never_seen_measures_exotic_chip_on_its_own_benign` (positional call with 9 args, must still work), new T4.
  - `_report(all_rows, cfg, self_test, chosen, n_dropped, ablation_lines, tests, cb_chance, cb_blocks, cb_before, cb_after, calib, examples, never_seen=None)` L707+: model card L720-721; never-seen table L752-760 (keep the 7-column prefix; the substring asserts in `test_never_seen_report_states_per_chip_false_alarm_and_notes`, for example `"| sh4 | 8 | 5 | 80.0% | 0.0% | 40.0% | 0.0% |"`, must stay true). Add `fold_dropped=None`.
- `phylax/cli.py` `cmd_build(args)` L88-97: L93-94 prints only `list(errors.items())[:10]` with `sha[:12]`. New `tests/test_cli.py` T6.
- `phylax/ingest.py` `ingest(path, qdir=None)` L53-87: L57 `binary = lief.ELF.parse(list(raw))` -> `parse_elf(raw)`; add `parse_elf` near `sha256_bytes` (L38). Tests: `tests/test_pipeline.py` (ingest on 7 chips; the no-exec gate), new T7; proof: item 11.
- `phylax/dataset.py` `is_executable(sample)` L87-91 (ET_EXEC or has_interpreter); `scan_dir(...)` L101-145 (per-file body L114-145; skip text "shared library" L127; `collected=today` L142). Tests: `test_scan_dir_finds_every_chip_and_dedupes`, `test_manifest_round_trip`, `test_featurize_caches_and_stacks`, `test_rejects_unknown_label`, `tests/test_packing.py::test_malicious_rows_need_an_approval_reference`; new T8-T10.
- `scripts/import_bazaar.py` (226 lines): constants L60-62; `lock_write` L65-70 (silently skips existing files); `unpack` L73-90 (drops upx's message); `main()` L93-221: read loop L113-144 (missing ZIP only counted, L125; parse L136); per-family clustering L155-160; writes L162-174; QA L176-192; `scan_dir` over the whole out dir L194-204 (rows without metadata are still merged, with approval_ref "(per file, from provenance.csv)" and family ""); `merge` keeps old malwarebazaar rows L205; collected = import date. Tests: `tests/test_neardup.py::test_import_groups_packed_by_unpacked_content` (calls `unpack`, `GROUP_DISTANCE`), new T11-T13.
- `scripts/fetch_debian_static.py` L88 and `scripts/fetch_exotic_static.py` L125: `lief.ELF.parse(list(b))` in `is_static_elf`. Verify: `py_compile`.
- `README.md` L65-67 (Import bullet, item 13) and L83 (status row "4–5", item 15).
- New, outside the repo: `RUN\parity_check.py`, `RUN\verify_manifest.py`; logs `RUN\*.out.log`, `*.err.log`, `*.exit`; evidence `RUN\parity_report.json`, `RUN\verify_manifest.out.txt`.
