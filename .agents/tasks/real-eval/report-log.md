# Write-up loop log (plan item 15)

## Iteration 1 (7 Dec 2026, no `review-report.json` yet, so the documents were written fresh)

### Written
- `reports/week4_results.md` (new): headline, data, exclusions, decisions and fixes, label QA,
  results, limitations, still open, how to reproduce, appendix.
- `README.md`: only the status row "4–5", now "done; first real results (516 MalwareBazaar rows,
  486 clean programs) in `reports/week4_results.md`, full numbers in `reports/eval.md`".
- `.agents/tasks/real-eval/summary.md` (new): the short run summary.
- Read-only helpers in this folder, each writing only its own output file:
  `writeup_numbers.py` -> `writeup_numbers.out.txt`; `upx_strings_check.py` ->
  `upx_strings_check.out.txt`; `upx_banner_pairs.py` -> `upx_banner_pairs.out.txt`;
  `failed_unpack_insn.py` -> `failed_unpack_insn.out.txt`; `writeup_number_check.py` ->
  `writeup_number_check.out.txt`. They read the manifest, CSVs, sample bytes and cached `.npz`;
  none trains a model, executes a sample or writes outside this folder.
- Not done: no `phylax eval`, no `phylax build`, no change to code, the manifest or the cache.

### Where each number comes from
- Every test result (all seven fold tests, never-seen table, calibration table, chip-blindness
  tables, ablation table, model-card pruning counts 1 to 79 over 28 folds and 1, example reasons):
  `reports/eval.md`, SHA256 `6E7FEEE6...37BE34`, written 14:01:36 by the single run, copied
  verbatim. The prose percentages 82.7%, 46.2%, 38.8% and 68.8% are those fractions x 100.
- Malware composition (chip x family, chip x packed state, linkage per chip, groups 384, size
  histogram, 19 mixed groups / 59 samples, `mb-g004`, exclusions by reason and family, unpack
  outcomes, twin outcomes 52 / 7, label QA by family, confusion, first_seen ranges and 2026
  counts): `verify_manifest.out.txt` (13:21 run; byte-identical to the 06:55 run).
- Clean composition (66 per core chip = 44 + 5 + 4 + 2 + 11; 8 per never-seen chip; sources;
  308 dynamic / 154 static; program names): `data/manifest.csv`, grouped by chip, source,
  linkage and packed; 61 core packages: `writeup_numbers.out.txt`.
- 29 chip moves (19 mips->mipsel, 6 x86->x86_64, 4 single moves) and "picked as ppc / sparc":
  `data/bazaar/wanted.csv` `chip_hint` against `import_log.csv` `chip`.
- Dynamic rows by family (26 / 14 / 5), 37 on core chips, 407 static core malware, the appendix
  (chip x family x packed state), the 31 new rows (12 aarch64, 29 on core chips, 16 Gafgyt / 8
  Mirai / 7 Tsunami, 3 twins) and the 485 kept rows with new `collected` and group names:
  `writeup_numbers.out.txt` (manifest against `data/manifest.after-first-import.bak.csv`).
- Failed-unpack table: `import_log.csv` (sha256, family, chip, packer, upx message),
  `parity_truncated_30.csv` (bytes present / header p_filesz), cached stats `n_insn`
  (`failed_unpack_insn.out.txt`). 9 zero-lift rows: `lift_zero_check.log` / `features-log.md`.
- Truncated files (30; 20 Mozi, 6 Gafgyt, 4 Mirai; arm 6, mips 10, mipsel 14; 1.1% to 95%; 8
  files 0 -> 1 to 362 instructions; 16 failed unpacks): `parity_truncated_30.md`.
- Parity (486/486 clean, 490/520 malware, exit 1, 04:08 to 04:44): `parity_report.json`,
  `parity.out.log`, `parity.start`, `parity.exit`. 486/486 after the build:
  `benign_npz.post-build.check.txt`.
- Static-PIE evidence (28 DF_1_PIE + 3 UPX without PT_DYNAMIC; 28 benign `.so`), the bad-cast
  explanation, decisions 1 to 6, the 24 = 76 - 52 miscount: `plan.md` decisions 1 to 6; the
  import guard list: `FEAT-002.json` findings and the two review documents in `task-real-eval/`.
  The stop "fired twice": `feat002_full_after_import.log` L279 and `review3_pytest.log` L122.
- Harness rows left out of held-out-family training (24 / 16 / 1 / 18), test-set sizes, the
  train-old/test-new cuts and date ranges (and `mb-g043`), packed-vs-unpacked composition (343 /
  56 / 191 / 151 / 40 / 119 / 21 / 25 / 16 / 9 / 8): `writeup_numbers.out.txt`, computed with the
  repo's own split builders on the manifest's core rows in manifest order, seed 1337 (no model).
- Label-QA detail (43 of 45, 25 of 34, 57 of 90 generic-only evidence; 163 readable + 18 stubs
  among the unclear) and the "drop unclear" cost (317 of 516 rows; 283 + 34; aarch64 47 -> 22,
  mips 42 -> 20, mipsel 85 -> 41): `writeup_numbers.out.txt` from `label_qa.csv`,
  `import_log.csv` and the manifest. The Gafgyt tie rule: `phylax/family_sig.py` `verify()`.
- Never-seen sizes (749 KB to 2,299 KB, 6 or 7 large per chip, malware median 119 KB): sizes in
  `data/manifest.csv` (`writeup_numbers.out.txt` and the manifest listing), KB = 1024 bytes.
- UPX facts (77/77 clean with "5.31", "1996-2026" and the banner; 45 malware with 3.91 to 5.02
  and the banner; 34 with neither, 33 tampered + 1 plain; 8 with "1996-2025"; column of `5.31`
  set in 54/77 vs 15/79): `upx_strings_check.out.txt`, `upx_banner_pairs.out.txt`.
- Derived in the text: 803 and 103 (bin sums of eval.md's calibration table), "6 of 8" middle
  bins with observed > predicted, 85% = 395/464, 6% = 31/516, 26% = 12/47, 1 in 6 = 77/462.
- Tests 69 -> 92, timings and the reproduce commands: `plan.md` items 12, 14a and 14b (verbatim),
  `features-log.md`, `eval-log.md`, `*.start` / `*.exit` files.

### Orchestrator findings (notification during this iteration), each verified
1. UPX version shortcut: verified on the bytes and in the cached features (helpers above).
   Correction: the clean copies say "1996-2026", not "1996-2025"; "1996-2025" also occurs in the 8
   malware packed with UPX 5.02, so it is not clean-only. The hashed column of "5.31" is shared
   with other tokens (set in 64/409 other clean and 32/437 other malware rows), so the report
   says "a model can learn", not "the model learned". Covered: headline caveats, section 5
   packed-vs-unpacked, section 6 first limitation, section 7.
2. Static-only next to the headline, with the 154 static clean programs (77 UPX copies) and
   "1 or 2 programs": verified from the manifest and the split sizes. Covered: headline bullet 2,
   section 5, section 6.
3. Never-seen worded as "every malware sample scored above every clean program, on small
   samples", with the 12.5% explained as the quantile rule on 8 programs
   (`own_threshold_detection` / `_never_seen` use `np.quantile(neg, 0.99)`). Covered: headline,
   section 5, section 6.
4. Example reasons are hashed tokens: 18 of 20 "a recurring embedded-string pattern", 2 "embedded
   HTTP request lines" (eval.md); string tokens hash into 4,096 buckets (`FeatureConfig`).
   Covered: headline caveats, section 5, section 6, section 7.
5. Held-out-family CI [0.185, 0.682]: covered in the headline caveats, section 5 and section 6.

### Records the prompt named that do not exist
`fix-log.md` and `review-fix.md` are not in this folder. Their content was taken from
`task-real-eval/features/FEAT-001.json` and `FEAT-002.json` (findings), the review documents
`task-real-eval/2026-12-07-063440-review.md` and `2026-12-07-131337-review.md`, and
`task-real-eval/verdict.json`.

### Self-check
`writeup_number_check.py` lists every number in `reports/week4_results.md` that does not occur
verbatim in the sources above: 393 distinct numbers, 8 not verbatim, all derived and correct
(82.7%, 46.2%, 38.8%, 68.8%, the quoted "100%", 85%, 2,299 KB, 26%). Unchanged after this
iteration: `data/manifest.csv` SHA256 `3F1340652C0A...2D14C00AD`, 1002 `.npz` in
`.cache/features/v8/`, `reports/eval.md` SHA256 `6E7FEEE6...37BE34`.
