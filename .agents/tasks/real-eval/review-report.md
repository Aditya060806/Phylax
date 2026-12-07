# Review: write-up stage (plan item 15), pass 1

**Verdict: APPROVED.** No blockers.

Reviewed: `reports/week4_results.md`, the `README.md` status table (against `baseline/README.md`) and
`summary.md`. I checked them against the brief's PROOF section, plan.md "What the write-up must
contain" (items 1 to 8 and the summary list), `reports/eval.md`, `verify_manifest.out.txt`,
`data/manifest.csv`, `label_qa.csv`, `import_log.csv` and the run records. I did not re-run
`phylax eval`, `phylax build` or pytest.

## Evidence

- **Numbers from `reports/eval.md`** (SHA256 `6E7FEEE6…37BE34`, unchanged since 14:01:36). Every
  figure in the write-up matches eval.md exactly: the 7 test tables (both models, detection@1%FPR
  [CI] and AUROC [CI]), all 11 columns of the 3 never-seen rows, the 10 calibration bins, the
  chip-blindness tables, the ablation table, the pruning counts (1 to 79 columns over 28 folds; 1
  global) and the example reasons (20 reasons: 18 "recurring embedded-string pattern", 2 "HTTP
  request lines"). The derived prose figures are also correct: 82.7/46.2/38.8/68.8%, 803 and 103
  rows, 6 of 8 middle bins with observed above predicted, the CI overlaps quoted for static-only,
  held-out-family and train-old/test-new, and 444 of 906.
- **Numbers from `verify_manifest.out.txt`**. These match exactly: chip x family, chip x packed
  state, 471/45 linkage, 384 groups with the size histogram, 19 mixed groups (59 samples),
  `mb-g004`, exclusions by reason and family, unpack outcomes (42+17 ok, 20 failed), twins
  (52 written, 7 identical), label QA by family, the confusion table, and first_seen ranges with
  their 2026 counts.
- **Independent spot checks.** I wrote `review_report_check.py`, a read-only script whose output
  is in `review_report_check.out.txt`. It reads the manifest, the CSVs and the ELF header bytes.
  - Clean rows per core chip: 44 OpenWrt + 5 Debian + 4 zig + 2 Week 1 builds + 11 UPX = 66.
    Core totals: 462 rows in 61 packages, 308 dynamic and 154 static.
  - Never-seen clean programs: names and sizes as stated (7 large on sh4 and m68k, 6 on sparc,
    749 KB to 2,299 KB; kinit replaces gpgv on sparc).
  - ET_DYN rows with static linkage: 31 malicious (29 on core chips, 12 on aarch64) and 0 benign.
  - Dynamic malware by family: Tsunami 26, Mirai 14, Gafgyt 5.
  - No malware group spans two chips, and no package holds both labels. `mb-g043`'s first row is
    Mirai, and it holds a Tsunami sample first seen 2022-01-18.
  - 29 chip moves, matching the stated breakdown. The PPC64 picks were all hinted ppc and the
    SPARC V9 picks sparc. 2 samples are tagged Kaiten.
  - The first import had 190 ok, 40 of them Tsunami, and its 4 REL objects were all "ok". The
    never-seen malware has a median of 119 KB and is all unpacked. All 516 malicious rows have
    collected 2026-12-06 and the exact approval wording.
- **Failed-unpack table.** All 20 rows match `import_log.csv` (upx messages),
  `parity_truncated_30.csv` (bytes present / p_filesz) and `failed_unpack_insn.out.txt`
  (instruction counts). The table gives 16 truncated files and 9 that lift nothing (8 Mozi,
  1 Mirai, matching `lift_zero_check.log`). Among the 30 truncated files, 8 went from 0 to 1-362
  instructions; that and the family/chip split come from the same CSV.
- **Other sources.**
  - The UPX statements match `upx_strings_check.out.txt` and `upx_banner_pairs.out.txt`.
  - The Gafgyt-bias statements match `family_sig.py` (9 markers, ties go to the family listed
    first) and the evidence counts in `writeup_numbers.out.txt` (43/45, 25/34, 57/90).
  - The never-seen threshold explanation matches `_never_seen` (`np.quantile(neg, 0.99)` with
    `>`), and the ablation's per-fold mean matches `select_blocks`.
  - The writer's split sizes are internally consistent: 343+119=462, 263+181=444, and 40+12
    twins = 52 in packed-vs-unpacked.
  - The Week 3 figures (25.2% and 19.5% on 385 programs) match `week3_findings.md`.
- **Plan coverage.** Items 1 to 8 are all present: headline, data, every exclusion, decisions 1
  to 6, parity (exit 1, then decision A), label QA, all results, every listed limitation, and
  the reproduce commands verbatim from items 12, 14a and 14b. The text says plainly that "drop
  unclear" was not applied, gives its cost (317 of 516 rows, no Mozi, a second eval) and states
  that no sample was executed.
- **README.** It has two changes against the baseline: the Import bullet, which FEAT-002 changed
  and the 13:13 review approved, and the 4–5 status row, now "done", pointing to
  `reports/week4_results.md` and `reports/eval.md` as plan item 15 asks.
- **summary.md.**
  - Its timings match the `.start` and `.exit` files and logs: tests 75, 92 and 92; build
    8 min 47 s; eval 20 min 47 s.
  - Its code-changed list equals a hash diff against `baseline/` exactly: 11 modified, 2 new.
  - It lists the backups as kept, and no repo code reads them.
  - It names the decisions to revisit.
- **Integrity.** The only repo files changed after the eval are `reports/week4_results.md` and
  `README.md`. These are unchanged: the code (last edit 06:47), `data/manifest.csv` (`3F134065…`),
  the 1002 `.npz` and `reports/eval.md`. `samples/` still holds 2044 files, including 479 ZIPs
  and 516 locked files.
- **Records.** `fix-log.md` and `review-fix.md` do not exist. The writer used FEAT-001/002.json,
  the 06:34 and 13:13 review documents and `verdict.json` instead, and these support the claims
  made.

## Not blocking

These are imprecise wording, not wrong data or results:
- "rewrote no file": the manifest and both CSVs were rewritten with identical bytes; only the
  locked files were left untouched.
- Raw bytes are called "below chance" on m68k and SH4, but both AUROC CIs contain 0.5.
- The "31 static-PIE" count includes 3 UPX-packed ET_DYN originals; section 3 explains this
  correctly.
