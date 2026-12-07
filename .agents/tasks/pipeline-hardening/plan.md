# Implementation Plan — PHYLAX pipeline hardening

Scope: six verified fixes (problem 4 already done in `.gitignore`). All work is Windows/PowerShell;
every command uses `.\.venv\Scripts\python.exe`. The repo is NOT git-initialised — do not run git,
do not create a worktree, work in place. Do not execute any sample. Download nothing.

Hard invariants that gate every item:
- `phylax/` must never spawn a process. `tests/test_pipeline.py::test_package_never_executes_anything`
  scans every `phylax/*.py` for the regex `subprocess | os.system | os.exec | os.spawn | Popen | eval( | exec(`.
  Any NEW or EDITED file under `phylax/` must contain none of those substrings — including inside strings,
  comments, docstrings, and `.eval(`/`.exec(` method calls. Write "executable"/"executes" (no trailing `(`),
  never `exec(`; byte-literal signatures like `b"execve"` are fine (no `(` after `exec`).
- Do NOT change feature extraction and do NOT bump `FEATURE_VERSION` (stays `"v8"` in `phylax/dataset.py`).
  None of these fixes touch `phylax/features/*` or `phylax/dataset.py` featurize/cache logic, so the 462
  cached npz files under `.cache/features/v8/` stay valid. The family verifier (item 11) is label-QA /
  attribution evidence only; it must never feed the feature vector.
- Keep public contracts: `dataset.load_matrices(rows)->(Xp,Xr,kept)`, `dataset.Row` fields,
  `phylax.model.PhylaxDetector/ChipLeakPruner/block_slices`, `evaluation.run_harness(...)`. The private
  split-builder signatures inside `evaluation.py` are NOT part of that contract and may change (item 1).
- Reports are written UTF-8; stdout banners stay ASCII (matches existing code).

Baseline verified today: `.\.venv\Scripts\python.exe -m pytest -q` → **50 passed** (~96s);
`.\.venv\Scripts\python.exe -m phylax.cli eval --report reports\eval.md` runs and writes the SELF-TEST report;
`.cache/features/v8/` holds 462 npz files; `tools/upx/upx.exe` is present; the venv has NO `tlsh`/`ssdeep`
module (so item 10 adds a pure-Python TLSH generator rather than importing one).

---

## FEAT-001 — Evaluation-harness honesty (problems 1 and 2). File: `phylax/evaluation.py` + its test. Independent of FEAT-002/003.

- [ ] 1. Make train-old/test-new a family-stratified time split (problem 1).
      Rewrite `train_old_test_new_folds` so it takes families and splits EACH family at its OWN median of
      per-group earliest `first_seen` ordinals: a group goes OLD (train) if its earliest member is `<= that
      family's median`, else NEW (test); pool OLD groups across families into the train positives and NEW
      groups into the test positives, so every well-populated family appears on BOTH sides. Keep the existing
      behaviour that benign is split by package (`_benign_halves`) and that a near-copy group never straddles
      the cut (decide per group by its earliest member). A family with fewer than 2 dated groups cannot be
      time-split: put its group(s) on the OLD/train side only (never create a test side made of one
      un-splittable family). Keep the final `if old.size==0 or new.size==0: return []` guard. Change the
      signature to `train_old_test_new_folds(y, groups, families, first_seen, seed)` and update the ONE caller
      in `_run` (`ph_tn, bl_tn, _ = run_test(train_old_test_new_folds(y, groups, families, first_seen, seed), y)`
      — `families` is already unpacked from `_arrays` there).
      Files: phylax/evaluation.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_evaluation.py` (after item 3 updates the test) — passes.

- [ ] 2. State the never-seen-chip false-alarm limitation in the report (problem 2).
      In `_report`, expand the `## Never-seen chips` prose (the lines beginning "Trained only on the core
      chips; …") to say plainly: this section measures DETECTION on malware for chips with no training data
      (sh4/m68k/sparc), but the 1% alarm threshold is calibrated on CORE-chip clean programs because there are
      NO clean programs for those exotic chips; therefore it is NOT a true per-chip false-alarm measurement,
      and a model that flagged everything unfamiliar could still score well here. Keep it ASCII, keep the
      existing table and the "_No malware for non-core chips…_" fallback line. Do not change `_never_seen`'s
      computation. Do not introduce the substring `exec(`/`eval(`.
      Files: phylax/evaluation.py
      Verify: `.\.venv\Scripts\python.exe -m phylax.cli eval --report reports\eval.md` runs; then
      `Select-String -Path reports\eval.md -Pattern 'not a true per-chip false-alarm'` finds the new sentence
      and the SELF-TEST banner is still present.

- [ ] 3. Update the evaluation tests for the family-stratified split.
      In `tests/test_evaluation.py`: (a) in `test_split_builders_group_disjoint`, change the call to
      `evaluation.train_old_test_new_folds(y, groups, families, collected, 1337)` (the `families` array is
      already unpacked from `_builder_arrays`) and REPLACE the old global-monotonic assertion
      (`ords[mtr].max() <= ords[mte].min()`) with group-disjointness only. (b) Add
      `test_train_old_test_new_is_family_stratified` using `_builder_arrays`: assert the single fold is
      group-disjoint; both `synth-alpha` and `synth-beta` appear among the train positives AND among the test
      positives; and WITHIN each family, max train-positive ordinal `<=` min test-positive ordinal (per-family
      monotonic even though it is not globally monotonic).
      Files: tests/test_evaluation.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_evaluation.py` — all pass incl. the new test.

- [ ] 4. (OPTIONAL — scaffold only, never run) Add `scripts/fetch_exotic_static.py` for sh4/m68k/sparc clean
      static programs, modelled on `scripts/fetch_debian_static.py` (same `ar`/`tar`/index parsing, SHA256
      check, static-ELF filter, `--out`/`--downloads` args). It MUST NOT download or run anything as a side
      effect of import; keep all network work inside `main()`. Add a header comment that sourcing exotic-chip
      clean programs is a user-gated follow-up and this file is a scaffold only. This directly supports the
      honesty point in item 2 (it is the path to a real per-chip false-alarm test later). Skip this item if
      time-constrained; nothing downstream depends on it.
      Files: scripts/fetch_exotic_static.py
      Verify: `.\.venv\Scripts\python.exe -m py_compile scripts\fetch_exotic_static.py` — compiles, nothing runs.

---

## FEAT-002 — Project-internal scratch space + unpack-then-scan (problems 5 and 3). Depends on FEAT-001 only for sequencing. Must land before FEAT-003 (both edit `scripts/import_bazaar.py`).

- [ ] 5. Add a project-internal, auto-cleaning scratch directory helper (problem 5, shared plumbing).
      Create `scripts/scratch.py` exposing a context manager `project_scratch(prefix="unpack-")` that
      `mkdir`s `<ROOT>/.scratch/`, makes a unique subdir there with `tempfile.mkdtemp(dir=<ROOT>/.scratch)`,
      `yield`s its `Path`, and in a `finally` removes it with `shutil.rmtree(..., onerror=<handler>)` where the
      handler clears the read-only bit (`os.chmod(path, stat.S_IWRITE)`) then retries — required on Windows so
      read-only scratch files still delete. `ROOT = Path(__file__).resolve().parents[1]`. Append `.scratch/`
      to `.gitignore`. This replaces the use of `%TEMP%` so repaired/decompressed bytes never leave the project
      tree. (Pure path/file ops — no subprocess, no banned substrings.)
      Files: scripts/scratch.py, .gitignore
      Verify: `.\.venv\Scripts\python.exe -m py_compile scripts\scratch.py`; then
      `.\.venv\Scripts\python.exe -c "import sys; sys.path.insert(0,'scripts'); import scratch; 
      from pathlib import Path;
      d=None;
      import contextlib
      " ` is not needed — instead run the one-liner in the FEAT file that enters `project_scratch()`, writes a
      file, exits, and asserts the dir is gone and lived under `.scratch\`.

- [ ] 6. Extract the scan-result builder into the package and reuse it from the CLI (problem 3, shared core).
      Create `phylax/scan.py` with `scan_sample(sample, lifted) -> dict` containing EXACTLY the dict `cmd_scan`
      builds today (sha256, chip, bits, endian, static, stripped, packer via `packing.detect(sample.raw)`,
      instructions, pcode_ops, syscalls Counter, unresolved_syscall_sites, string_evidence from
      `strings_consts`, `verdict: None`). It reads bytes only — no process, no `exec(`/`eval(`. Refactor
      `cli.cmd_scan` to `s = ingest(...)`, `r = lift_sample(s)`, `print(json.dumps(scan.scan_sample(s, r), indent=2))`
      so the CLI output is byte-for-byte unchanged.
      Files: phylax/scan.py, phylax/cli.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_pipeline.py::test_package_never_executes_anything`
      passes (phylax/scan.py is clean); and
      `.\.venv\Scripts\python.exe -m phylax.cli scan samples\benign_bin\syscall_probe-arm.elf` prints the same
      JSON keys as before (chip, syscalls, string_evidence, verdict).

- [ ] 7. Move the decompression scratch for both unpack scripts into the project (problem 5).
      In `scripts/unpack_upx.py` and in `scripts/import_bazaar.py::unpack`, replace
      `tempfile.TemporaryDirectory()` with `project_scratch()` from item 5 (add `sys.path.insert(0, str(ROOT/"scripts"))`
      then `from scratch import project_scratch`, or import via the existing `ROOT` on `sys.path`). Keep the
      existing `upx -d` call and the read-only `os.chmod(..., stat.S_IREAD)` on written outputs. `upx -d` is the
      only process started, and only decompresses; nothing is executed. (These are in `scripts/`, so subprocess
      is allowed.)
      Files: scripts/unpack_upx.py, scripts/import_bazaar.py
      Verify: `.\.venv\Scripts\python.exe -m py_compile scripts\unpack_upx.py scripts\import_bazaar.py`; then run
      `scripts\unpack_upx.py samples\benign\upx\arm <scratch-out>` on one packed clean file and confirm it writes
      an `__unpacked` copy whose sha256 equals the original program's row and that `<ROOT>\.scratch\` is empty
      afterwards (no leftover temp dir).

- [ ] 8. Add the unpack-then-scan wrapper for packed input (problem 3).
      Create `scripts/scan_unpacked.py` exposing `scan_path(path) -> dict`: read bytes; if
      `packing.detect(raw).packer` is `upx`/`upx-tampered`, `repair_upx` then `upx -d` inside `project_scratch()`
      to a locked file, `ingest` that unpacked file, `lift_sample`, and return `scan.scan_sample(...)` with an
      extra wrapper-only key recording the outer packer and the packed sha256; otherwise scan the input directly.
      A `main()` prints the JSON (argparse `file`, `--upx`). Unpacking lives here in `scripts/`, so the package
      stays process-free. Reuse `find_upx`-style resolution like `scripts/unpack_upx.py`.
      Files: scripts/scan_unpacked.py
      Verify: `.\.venv\Scripts\python.exe scripts\scan_unpacked.py samples\benign\upx\arm\busybox-static__busybox__upx`
      prints a scan JSON with chip `arm` and `packer` `none` (the UNPACKED program), plus the outer-packer note.

- [ ] 9. Test the unpack-then-scan equivalence (problem 3 proof).
      Add `tests/test_scan_unpacked.py` (import the script module via `sys.path.insert(0, str(ROOT/"scripts"))`,
      like the gate test imports `overlap_gate`). `pytest.skip` if `tools/upx/upx.exe` / `upx` is absent. For a
      few packed clean programs under `samples/benign/upx/<chip>/…__upx`, assert `scan_path(packed)` equals
      `scan.scan_sample(ingest(original), lift_sample(...))` on the comparable fields (sha256, chip, syscalls,
      string_evidence, packer) — they match exactly because UPX round-trips the clean corpus to identical bytes
      (verified in `reports/upx_roundtrip.md`). Find each original from the manifest row sharing the packed row's
      `package` and `chip`.
      Files: tests/test_scan_unpacked.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_scan_unpacked.py` — passes (or skips cleanly if upx missing).

---

## FEAT-003 — Label attribution + content-based near-copy grouping (problems 6 and 7). Depends on FEAT-002 (reuses `unpack`/scratch in `import_bazaar.py`).

- [ ] 10. Add a pure-Python TLSH digest generator and test it (problem 7, enabling helper).
      Add `digest(data: bytes) -> str | None` to `phylax/neardup.py` that computes a TLSH digest in the exact
      35-byte / 70-hex `T1…` layout the existing `parse()`/`distances()` already consume (1 checksum byte, 1
      log-length byte, 1 quartile byte `(q2<<4)|q1`, then 32 body bytes of 128 2-bit buckets ordered to match
      `parse()`'s `(6,4,2,0)` extraction, with the same `_swap` nibble convention on the three header bytes).
      Implement the standard algorithm: a sliding 5-byte window, Pearson-hash triplets into 128 buckets, derive
      q1/q2 quartile ratios, log-length `lvalue`, and a checksum; return `None` for inputs too small/low-variance
      to hash (matching real TLSH's minimum). Pure Python/`numpy`, bytes only — no process, no banned substrings.
      It must be internally consistent (same bytes → same digest; one-byte change → small distance; unrelated →
      large), since `import_bazaar` groups by OUR digests only (it no longer mixes MalwareBazaar digests into the
      grouping path). Add `tests/test_neardup.py`: `digest(x)` round-trips through `parse()` (not `None`),
      `distances([digest(x), digest(x)])` is 0 on the diagonal, a 1-byte edit gives a small distance and
      unrelated data a large one, and `cluster([...])` groups the near-identical pair.
      Files: phylax/neardup.py, tests/test_neardup.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_neardup.py tests/test_packing.py::test_tlsh_distance_and_clusters`
      — all pass (the existing TLSH-distance test still passes, proving `parse`/`distances` are unchanged).

- [ ] 11. Add the bytes-only family-signature verifier and test it (problem 6).
      Create `phylax/family_sig.py` recognising the public static markers of Mirai, Gafgyt/Bashlite, Mozi,
      Tsunami/Kaiten from bytes only — NEVER as a model feature. Define `FAMILY_SIGNATURES` (family -> list of
      `(pattern, label)`) and `verify(data: bytes) -> FamilyVerdict` (a small dataclass: `family`, `score`,
      `evidence: list[str]`, `agrees_with(tag)`), scoring each family by distinct markers hit and returning the
      best family with its evidence (or an "unclear" verdict below a threshold). Grounded signatures (public
      IOCs; implementer finalises the exact token set and thresholds against the fixtures):
      · Mirai — `b"/bin/busybox "` + `b": applet not found"` probe pair (tag-agnostic: MIRAI/WICKED/…); a
        distinctive credential/table token scanned BOTH as plaintext and XOR-0x22 encoded (Mirai's table cipher
        nets to single-byte 0x22), via a small `_xor(data, 0x22)` helper; `b"/dev/watchdog"`.
      · Gafgyt/Bashlite — command tokens such as `PING`/`PONG`/`TCP`/`UDP`/`STD`/`SCANNER`/`KILLATTK`/`HTTPFLOOD`
        (+ `GETLOCALIP`); require several to co-occur to avoid false hits on benign strings.
      · Mozi — literal `b"Mozi"`/`b"Mozi.m"` and DHT/config markers (`[ss]`,`[hp]`,`[cpu]`,`[nd]`,`[count]` and
        BitTorrent DHT tokens like `find_node`/`get_peers`/`info_hash`); note Mozi tampers the UPX p_info, so the
        verifier is most reliable on UNPACKED bytes (supplied by item 12).
      · Tsunami/Kaiten — IRC command set `PRIVMSG`/`NICK` + handlers `PAN`/`UDP`/`TSUNAMI`/`GETSPOOFS`/`KILLALL`
        and the literals `TSUNAMI`/`KAITEN`.
      Keep EVERY literal and line free of the substrings `eval(`/`exec(` (use `b"execve"` etc. only without a
      trailing `(`). Add `tests/test_family_sig.py` built from SYNTHETIC fixtures the way `tests/test_packing.py`
      builds synthetic UPX headers: construct a buffer embedding a family's exact markers (and, for Mirai, the
      XOR-0x22 form) and assert `verify()` names that family with evidence; assert a benign-looking buffer and a
      cross-family buffer are "unclear"/correctly separated; assert `agrees_with` flags a MalwareBazaar-tag
      mismatch.
      Files: phylax/family_sig.py, tests/test_family_sig.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_family_sig.py tests/test_pipeline.py::test_package_never_executes_anything`
      — new tests pass and the no-exec scan still finds nothing under `phylax/`.

- [ ] 12. Wire grouping-on-unpacked-bytes and family label-QA into import (problems 7 and 6).
      In `scripts/import_bazaar.py`: (a) unpack each packed sample ONCE up front (reuse `unpack`, which now uses
      the project scratch from item 7) and keep the unpacked bytes on the sample dict so they serve both the
      near-copy grouping and the unpacked twin; (b) compute the grouping key from CONTENT: for each sample use
      `neardup.digest(unpacked_bytes if packed else raw_bytes)` and cluster on THOSE digests (replace the current
      `neardup.cluster([s["tlsh"] …])` which used MalwareBazaar's packed-file TLSH), falling back to the sample's
      `tlsh` only when `digest` returns `None`; (c) run `family_sig.verify` as a label-QA / attribution-evidence
      step on each sample's UNPACKED bytes when available (else raw), compare to the MalwareBazaar tag, and write
      the per-sample evidence to a new `label_qa.csv` beside the imported ELFs (sha256, mb_family, verified_family,
      evidence, agreement). FLAG unclear/mismatched samples (record them and print a summary) rather than dropping
      them — the decided policy: the corpus is user-gated and precious, signatures can be absent in novel/packed
      variants, and PS-3 asks for attribution WITH stated evidence, which flagging preserves. Do NOT add columns to
      `dataset.Row`/`manifest.csv` (keep that contract); the evidence lives in `label_qa.csv`. This file only runs
      when real malware is present (out of scope to execute), so correctness rides on items 10–11's unit tests
      plus a compile/import check here.
      Files: scripts/import_bazaar.py
      Verify: `.\.venv\Scripts\python.exe -m py_compile scripts\import_bazaar.py`; then
      `.\.venv\Scripts\python.exe -c "import sys; sys.path.insert(0,'scripts'); import import_bazaar; print(hasattr(import_bazaar,'unpack'))"`
      prints `True` (module imports cleanly with the new `neardup`/`family_sig` use).

---

## Final full-suite + end-to-end + invariants gate (run after all items)

- [ ] 13. Prove the whole task is done and nothing regressed.
      Files: (none — verification only)
      Verify, all must hold:
      · `.\.venv\Scripts\python.exe -m pytest -q` → all pass (50 existing + the new tests), INCLUDING
        `tests/test_pipeline.py::test_package_never_executes_anything`.
      · `.\.venv\Scripts\python.exe -m phylax.cli eval --report reports\eval.md` runs to completion; the
        train-old/test-new section is no longer a family proxy and the never-seen-chips section carries the
        explicit false-alarm-limitation statement; the SELF-TEST banner remains.
      · `.\.venv\Scripts\python.exe -c "import phylax.dataset as d; print(d.FEATURE_VERSION)"` prints `v8`, and
        `(Get-ChildItem .cache\features\v8 -File).Count` is still `462` (cache untouched).
      · Write `.agents\tasks\pipeline-hardening\summary.md`: a short note of what changed and why.

---

## Digest

Build/test commands (discovered during exploration; use these everywhere):
- Full suite: `.\.venv\Scripts\python.exe -m pytest -q` — **50 passed today (~96s)**; this is the green baseline.
- Targeted: `.\.venv\Scripts\python.exe -m pytest -q <path>`; no-exec gate: `… tests/test_pipeline.py::test_package_never_executes_anything`.
- End-to-end report: `.\.venv\Scripts\python.exe -m phylax.cli eval --report reports\eval.md`.
- Script sanity: `.\.venv\Scripts\python.exe -m py_compile scripts\<file>.py`.
- No feature rebuild is needed (cache is warm); never bump `FEATURE_VERSION`.

Files touched, the block to change, the covering test, and what was verified:

- `phylax/evaluation.py`
  - Block: `def train_old_test_new_folds(y, groups, first_seen, seed)` (the body that computes
    `med = float(np.median(list(earliest.values())))` over ALL positive groups). Change signature to add
    `families` and split per family at the family's own median; update the single caller in `_run`
    (`ph_tn, bl_tn, _ = run_test(train_old_test_new_folds(...), y)`). Also the `_report` block
    `L += ["## Never-seen chips", "", "Trained only on the core chips; …"]` — expand the prose per item 2.
  - Covered by: `tests/test_evaluation.py::test_split_builders_group_disjoint` (updated) and new
    `::test_train_old_test_new_is_family_stratified`; report prose by the item-2 `Select-String` check.
  - Verified today: these builders and `run_harness` pass in the 50-green baseline; `_arrays` already returns a
    `families` array in `_run`, so the caller change is local.

- `tests/test_evaluation.py`
  - Block: `test_split_builders_group_disjoint` (its `train_old_test_new_folds(...)` call + the
    `ords[mtr].max() <= ords[mte].min()` assertion) and a new family-stratified test using `_builder_arrays`.
  - Verified today: file passes at baseline; `_builder_arrays` already yields `families` and interleaved dates.

- `scripts/fetch_exotic_static.py` (NEW, optional) — mirrors `scripts/fetch_debian_static.py`. Covered by
  `py_compile` only (must never download/run). No runtime dependency elsewhere.

- `scripts/scratch.py` (NEW) — `project_scratch()` context manager + `.scratch/` added to `.gitignore`.
  Covered by `py_compile` + the enter/exit/cleanup one-liner in item 5. Pure file ops; no banned substrings.

- `phylax/scan.py` (NEW) — `scan_sample(sample, lifted) -> dict`, lifted verbatim from current
  `cli.cmd_scan`'s dict. Covered by `test_package_never_executes_anything` (no-exec) and the manual
  `phylax scan` JSON check. Bytes-only; must not contain `exec(`/`eval(`.

- `phylax/cli.py`
  - Block: `cmd_scan` (lines building `out = {…}`). Replace the inline dict with `scan.scan_sample(s, r)`.
  - Covered by: the `phylax scan` smoke check; `cli.py` already passes the no-exec gate today.

- `scripts/unpack_upx.py`, `scripts/import_bazaar.py`
  - Block: `with tempfile.TemporaryDirectory() as tmp:` (in `unpack_upx.main` and in `import_bazaar.unpack`).
    Replace with `project_scratch()`. In `import_bazaar` also (item 12): unpack-once + `neardup.digest`
    grouping (replacing `neardup.cluster([s["tlsh"] …])`) + `family_sig.verify` QA writing `label_qa.csv`.
  - Covered by: `py_compile` + import check for `import_bazaar`; item 7's one-file unpack smoke run for scratch.
    Full import cannot run (no real malware, in scope); grouping/verifier correctness rides on items 9–11.
  - Verified today: both scripts import `phylax` cleanly; `unpack()` already shells `upx -d` in `scripts/`.

- `scripts/scan_unpacked.py` (NEW) — `scan_path(path)` (unpack-in-scratch then `scan.scan_sample`) + `main()`.
  Covered by `tests/test_scan_unpacked.py` (upx-gated). Verified: `tools/upx/upx.exe` present, so it runs here.

- `tests/test_scan_unpacked.py` (NEW) — packed clean program scans identical to its unpacked original
  (byte-identical via UPX round-trip, per `reports/upx_roundtrip.md`). Skips if upx absent.

- `phylax/neardup.py`
  - Block: add `digest(data: bytes) -> str | None` near `cluster()`, emitting the `T1`+70-hex layout that the
    existing `parse()`/`distances()` consume unchanged. Pure Python/numpy; bytes-only.
  - Covered by: new `tests/test_neardup.py` (round-trip via `parse`, self-distance 0, small-edit vs unrelated,
    clustering) and the existing `tests/test_packing.py::test_tlsh_distance_and_clusters` (unchanged → still green).

- `phylax/family_sig.py` (NEW) + `tests/test_family_sig.py` (NEW)
  - Block: `FAMILY_SIGNATURES`, `verify(data)->FamilyVerdict`, `_xor(data, 0x22)` helper. Bytes-only; NEVER a
    model feature; must not contain `exec(`/`eval(`.
  - Covered by: `tests/test_family_sig.py` (synthetic per-family fixtures, Mirai XOR-0x22 case, mismatch flag)
    and the no-exec gate.

- `.gitignore` — add `.scratch/` (and `samples/malicious/` is already present from problem 4).

- `.agents/tasks/pipeline-hardening/summary.md` (NEW) — short note of what changed and why (item 13).

Not touched (and must stay so): `phylax/features/*`, `phylax/dataset.py` feature/cache logic, `FEATURE_VERSION`
(`"v8"`), the 462 npz under `.cache/features/v8/`, `phylax/model.py`, and `dataset.Row`/`manifest.csv` columns.
