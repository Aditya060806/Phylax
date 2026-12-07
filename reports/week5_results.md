# Week 5 results: reworked clean corpus, second real evaluation (8 Dec 2026)

Full numbers: `reports/eval.md`, from one `phylax eval` run in REAL mode (8 Dec 2026, 04:12 to
04:53, seed 1337, 2000 bootstrap resamples) on 1121 rows: 605 clean programs and the same 516
MalwareBazaar rows as week 4 (byte-identical, checked by
`.agents/tasks/improve/verify_manifest_week5.py`). Week-4 numbers are from
`reports/week4_results.md`. The detector, its feature blocks and the tests are the same as in
week 4. The clean corpus and the wording of the reasons changed. Every corpus change and its
source: `.agents/tasks/improve/corpus_changes.md`. Run logs: `.agents/tasks/improve/eval/`.

**Safety: no sample was executed.** The only programs started were `zig cc` (building clean
tools) and the official `upx.exe` builds (packing clean programs).

## Headline

- **LOAO changed little for PHYLAX and fell for raw bytes.** PHYLAX: 0.777 [0.669, 0.865], AUROC
  0.983 (week 4: 0.827, AUROC 0.989). Raw bytes: 0.333 [0.255, 0.403], AUROC 0.881 (week 4:
  0.462, AUROC 0.929).
- **On static-only, PHYLAX is now ahead of raw bytes**: 0.550 [0.452, 0.663] against 0.506
  [0.437, 0.587] (week 4: 0.388 against 0.688). The CIs overlap.
- **Without the UPX 5.31 shortcut, PHYLAX catches no packed malware at 1% false alarms.**
  Packed-vs-unpacked: 0.000, AUROC 0.640 [0.531, 0.744] (week 4: 0.360, AUROC 0.826).
- **Train-old/test-new fell**: 0.470 [0.348, 0.613] against 0.895 [0.691, 0.950]. The CIs do not
  overlap.
- **SPARC, the never-seen chip that now has small clean programs, fell**: AUROC 0.928 [0.855,
  0.980] against 1.000, and 40.9% detection at 2.7% false alarms.
- Random labels sit at chance for both models.

## 1. What changed

| item | commit | change |
|---|---|---|
| FEAT-001 readable reasons | d96592f | A string-token reason quotes the scored file's own string behind the hashed bucket, for example `an embedded string such as "host"`. No feature change; the v8 caches stay valid. |
| FEAT-002 static clean programs | 60b801a | 117 new static clean programs. Core chips: the same 10 more on each of the 7 (70 rows): mongoose, civetweb, redir, tcptunnel and masscan built with zig; bash-static, e2fsck-static, cdebootstrap-static and chkrootkit from Debian; toybox 0.8.15. Never-seen chips: sh4 +9, m68k +9, sparc +29 (47 rows), from the Debian ports and archive and prebuilt toybox and busybox. All sources are SHA256-pinned in the scripts' `.lock` files. |
| FEAT-003 UPX mirror | 6cbc7b8 | The 77 clean copies packed with UPX 5.31 left the manifest (files kept in `samples/benign/upx-5.31.retired/`). 79 clean twins replace them, one per packed malware sample on the same chip, packed with that sample's recipe: UPX release (3.91 to 5.02, official builds), method and level, tamper kind, replaced magic, and `$Id`/banner lines present or not. A depth-3 tree on these fields, leave-one-chip-out, scores AUROC 0.500 (`reports/upx_parity.md`, PASS). |
| FEAT-004 build and evidence | f4aa4bd | Feature build of all 1121 rows, 0 failures. A corpus token list (`.cache/vocab/v8/string_tokens.json`) names a string bucket when the file's own strings cannot. Malicious-row check, `reports/corpus_table.md`. Full pytest: 94 passed. |

Clean programs went from 486 to 605: from 462 to 534 on the core chips and from 24 to 71 on the
never-seen chips. Of the 20 reasons in the report's examples, 11 now quote the file's own string, 7
name a corpus token and 2 name a syscall or an HTTP user-agent. In week 4, 18 of 20 read "a
recurring embedded-string pattern".

## 2. Clean corpus against the targets

Source: `reports/corpus_table.md`. The malware's packed share is packed originals over all malware
rows of the chip.

| chip | clean (week 4) | unpacked static (packages) | static network tools | packed clean / packed malware | packed share, clean / malware | malware | clean:malware |
|---|---|---|---|---|---|---|---|
| **target** | | 40-50 static per core chip | 15+ | | matching | | 1:1 to 2:1 |
| arm | 77 (66) | 21 (20) | 9 | 12 / 12 | 15.6% / 16.4% | 73 | 1.05 |
| mips | 80 (66) | 21 (20) | 9 | 15 / 15 | 18.8% / 35.7% | 42 | 1.90 |
| mipsel | 80 (66) | 21 (20) | 9 | 15 / 15 | 18.8% / 17.6% | 85 | 0.94 |
| ppc | 74 (66) | 21 (20) | 9 | 9 / 9 | 12.2% / 15.5% | 58 | 1.28 |
| x86 | 74 (66) | 21 (20) | 9 | 9 / 9 | 12.2% / 14.5% | 62 | 1.19 |
| x86_64 | 77 (66) | 21 (20) | 9 | 12 / 12 | 15.6% / 15.6% | 77 | 1.00 |
| aarch64 | 72 (66) | 21 (20) | 9 | 7 / 7 | 9.7% / 14.9% | 47 | 1.53 |
| sh4 | 17 (8) | 17 (15) | 3 | 0 / 0 | - | 25 | 0.68 |
| m68k | 17 (8) | 17 (15) | 3 | 0 / 0 | - | 25 | 0.68 |
| sparc | 37 (8) | 37 (15) | 2 | 0 / 0 | - | 22 | 1.68 |

Each core chip also has the same 44 dynamic OpenWrt programs as in week 4.

- **40-50 static clean programs per core chip: not met.** Each core chip has 21 distinct static
  programs (week 4: 11), or 28 to 36 static files counting the packed twins, which are copies of
  those 21. The list must be the same on all 7 chips, so a program counts only if it exists for
  every chip: C programs zig can build without `./configure` (there is no shell here to run
  configure scripts), static Debian packages present in bookworm, buster (mips) and jessie (ppc),
  toybox, and the 2 Week-1 programs. Every candidate in the plan was added except zutils, which
  is dynamic on bookworm. Reaching 40 needs about 20 more such programs per chip; none were tried
  this round.
- **15+ network tools per chip: not met.** Each core chip has 9 static ones: darkhttpd,
  microsocks, mongoose, civetweb, redir, tcptunnel, masscan, busybox and toybox. sh4 and m68k have
  3 (two busybox builds and toybox), sparc 2 (two busybox builds). The never-seen chips get no
  zig-built tools: zig 0.17.1 has no m68k code generator and no static musl target for sh4 or
  sparc. The count covers static programs only; the dynamic OpenWrt programs are not counted.
- **Packed share matching the malware: met by count and recipe, not exactly by share.** Every
  chip has as many packed clean programs as packed malware, with the same recipes. Equal counts
  give equal shares only where the clean and malware totals are equal. The shares are within 3.3
  points on arm, mipsel, ppc, x86 and x86_64, and further apart on aarch64 (9.7% against 14.9%)
  and mips (18.8% against 35.7%), the chips with the most clean programs per malware sample.
- **Clean:malware 1:1 to 2:1: not met on mipsel, sh4 and m68k.** mipsel is at 0.94 (80/85). The
  shared core list gives every core chip 72 to 80 clean programs, while malware runs from 42
  (mips) to 85 (mipsel), and no single count fits both: 2 x 42 = 84 is below 85. sh4 and m68k
  are at 0.68 (17/25), because of the build limits above.
- **Small clean programs on the never-seen chips (week 4's size gap): met on sparc only.** sparc
  has 26 clean programs under 50 KB, and its clean median is 14 KB against 97 KB for its malware.
  sh4 has none under 50 KB and m68k one; their clean medians are 750 and 758 KB against 132 and
  137 KB. The packages the ports add there are glibc static builds of 463 to 649 KB, and the
  prebuilt toybox and busybox are 0.77 to 1.0 MB.

## 3. Results: week 4 against week 5

The core-chip tests now hold 534 clean and 444 malware rows (week 4: 462 and 444). Static-only
holds 226 static clean programs, 147 distinct plus 79 packed twins (week 4: 154, 77 plus their 77
UPX 5.31 copies), and 407 static malware rows. Every test trains on core-chip rows only.

| test | week | PHYLAX det@1%FPR [95% CI] | PHYLAX AUROC [95% CI] | raw bytes det@1%FPR [95% CI] | raw bytes AUROC [95% CI] |
|---|---|---|---|---|---|
| LOAO | 4 | 0.827 [0.736, 0.919] | 0.989 [0.984, 0.994] | 0.462 [0.369, 0.547] | 0.929 [0.913, 0.944] |
| LOAO | 5 | 0.777 [0.669, 0.865] | 0.983 [0.976, 0.989] | 0.333 [0.255, 0.403] | 0.881 [0.861, 0.901] |
| leave-one-ISA-family-out | 4 | 0.863 [0.784, 0.935] | 0.985 [0.977, 0.992] | 0.027 [0.014, 0.043] | 0.766 [0.734, 0.797] |
| leave-one-ISA-family-out | 5 | 0.822 [0.761, 0.881] | 0.978 [0.969, 0.986] | 0.014 [0.002, 0.036] | 0.731 [0.700, 0.762] |
| static-only | 4 | 0.388 [0.265, 0.617] | 0.903 [0.876, 0.928] | 0.688 [0.572, 0.737] | 0.927 [0.906, 0.946] |
| static-only | 5 | 0.550 [0.452, 0.663] | 0.920 [0.899, 0.939] | 0.506 [0.437, 0.587] | 0.876 [0.849, 0.901] |
| held-out-family | 4 | 0.541 [0.185, 0.682] | 0.952 [0.939, 0.963] | 0.300 [0.245, 0.424] | 0.928 [0.912, 0.943] |
| held-out-family | 5 | 0.568 [0.187, 0.680] | 0.939 [0.923, 0.953] | 0.547 [0.477, 0.613] | 0.924 [0.907, 0.938] |
| train-old/test-new | 4 | 0.895 [0.691, 0.950] | 0.971 [0.950, 0.988] | 0.674 [0.608, 0.812] | 0.934 [0.907, 0.959] |
| train-old/test-new | 5 | 0.470 [0.348, 0.613] | 0.950 [0.928, 0.969] | 0.508 [0.436, 0.702] | 0.914 [0.883, 0.941] |
| packed-vs-unpacked | 4 | 0.360 [0.160, 0.560] | 0.826 [0.709, 0.913] | 0.000 [0.000, 0.000] | 0.410 [0.313, 0.503] |
| packed-vs-unpacked | 5 | 0.000 [0.000, 0.000] | 0.640 [0.531, 0.744] | 0.000 [0.000, 0.000] | 0.288 [0.197, 0.384] |
| random-labels | 4 | 0.005 [0.000, 0.018] | 0.505 [0.468, 0.542] | 0.018 [0.007, 0.032] | 0.501 [0.464, 0.538] |
| random-labels | 5 | 0.016 [0.000, 0.032] | 0.498 [0.462, 0.535] | 0.005 [0.000, 0.029] | 0.477 [0.440, 0.513] |

Never-seen chips (trained on the 7 core chips only; each chip's threshold comes from its own clean
programs):

| chip | week | clean / malware | false alarms (both models) | PHYLAX det@1%FPR [95% CI] | PHYLAX AUROC [95% CI] | raw bytes det@1%FPR [95% CI] | raw bytes AUROC [95% CI] |
|---|---|---|---|---|---|---|---|
| sh4 | 4 | 8 / 25 | 12.5% | 100.0% [100.0, 100.0] | 1.000 [1.000, 1.000] | 0.0% [0.0, 16.0] | 0.330 [0.105, 0.590] |
| sh4 | 5 | 17 / 25 | 5.9% | 100.0% [100.0, 100.0] | 1.000 [1.000, 1.000] | 0.0% [0.0, 32.0] | 0.311 [0.162, 0.478] |
| m68k | 4 | 8 / 25 | 12.5% | 100.0% [100.0, 100.0] | 1.000 [1.000, 1.000] | 4.0% [0.0, 24.0] | 0.435 [0.190, 0.690] |
| m68k | 5 | 17 / 25 | 5.9% | 100.0% [100.0, 100.0] | 1.000 [1.000, 1.000] | 40.0% [20.0, 64.0] | 0.631 [0.452, 0.793] |
| sparc | 4 | 8 / 22 | 12.5% | 100.0% [100.0, 100.0] | 1.000 [1.000, 1.000] | 31.8% [13.6, 63.6] | 0.659 [0.443, 0.852] |
| sparc | 5 | 37 / 22 | 2.7% | 40.9% [22.7, 72.7] | 0.928 [0.855, 0.980] | 31.8% [18.2, 68.2] | 0.784 [0.639, 0.902] |

- **False alarms on the never-seen chips** are one clean program: 1/17 = 5.9% on sh4 and m68k,
  1/37 = 2.7% on sparc (week 4: 1/8 = 12.5%). The threshold is the 99th percentile of the chip's
  own clean scores, which sits below the top clean score, so "1% FPR" detection there is measured
  at these rates.
- **LOAO and leave-one-ISA-family-out**: PHYLAX lost 4 to 5 points, with overlapping CIs. Raw
  bytes lost more on LOAO, where their AUROC CIs do not overlap. PHYLAX's detection CI stays above
  raw bytes' on both tests.
- **Static-only**: LOAO (0.777) is still well above static-only (0.550), so linkage may still
  lift the tests that mix static and dynamic programs. 1% of 226 clean programs is 2 programs.
- **Held-out-family**: PHYLAX is about where it was, with the same wide CI. Raw bytes rose from
  0.300 to 0.547 (the CIs do not overlap), so the two models are now level.
- **Train-old/test-new**: AUROC fell much less than detection (0.971 to 0.950, still above raw
  bytes' 0.914 with overlapping CIs), so the loss sits at the top of the clean scores, where the
  1% threshold is set. The cause was not measured. One candidate is the packed clean twins, which
  now score like packed malware (next item).
- **Packed-vs-unpacked**: in week 4 every packed clean program carried "UPX 5.31" and no packed
  malware did. The twins now carry the malware's own UPX lines. PHYLAX still ranks packed malware
  above the test's clean programs more often than chance (AUROC CI above 0.5) but catches none at
  1% false alarms. Raw bytes stay below chance.
- **Never-seen chips**: sparc is now the most informative of the three. Its added clean programs
  are small like its malware, and PHYLAX no longer separates the two perfectly. On sh4 and m68k,
  PHYLAX's AUROC of 1.000 rests on 17 clean programs that are still far larger than the malware,
  so size may explain part of it.

## 4. Limitations

- **Few static clean programs**: 21 distinct per core chip against the 40-50 target, and 9 static
  network tools against 15. Static-only's 1% point is 2 clean programs.
- **Linkage**: 308 of the 534 core-chip clean programs are dynamic OpenWrt packages, while 407 of
  the 444 core-chip malware rows are static. LOAO, leave-one-ISA-family-out, held-out-family and
  train-old/test-new mix both.
- **sh4 and m68k**: 17 clean programs each, all large (0 and 1 under 50 KB). Their AUROC of 1.000
  may reflect size and program type, and their detection is measured at 5.9% false alarms.
- **UPX residuals** (`reports/upx_parity.md`, FEAT-003): 16 packed malware files are cut short
  while their twins are complete, so the twins keep loader code and texts the malware lost. The
  loader texts "PROT_EXEC|PROT_WRITE failed." and "/proc/self/exe" appear in 54 and 50 of the 79
  packed clean files, against 27 and 30 of the 79 packed malware. A depth-3 tree that may use
  text presence reaches leave-one-chip-out AUROC 0.771 on the packed files; the PASS check uses
  the recipe fields only. Packed clean files are also larger (median 110,140 against 56,160
  bytes).
- **Packed malware is not caught at 1% false alarms** by either model. 20 packed malware samples
  cannot be unpacked and are scored on the UPX stub (unchanged from week 4).
- **Clean:malware** is below 1:1 on mipsel (0.94), sh4 and m68k (0.68).
- **Static-PIE** was not a target this round, so week 4's finding that all 31 static-PIE rows are
  malware was not re-checked.
- **Reasons**: 7 of the 20 example reasons name the corpus's most common token for a bucket the
  file does not fill, and the wording does not say the string is absent. The quoted tokens are
  often common words ("option", "used", "valid", "libc.so"). `phylax scan` still returns no
  verdict, because there is no saved model or threshold.
- **Unchanged from week 4**: noisy family labels (held-out-family PHYLAX CI 0.187 to 0.680) and
  the "drop unclear" rule not applied; mostly 2026 dates in train-old/test-new; 30 truncated
  malware rows; CIs resample rows rather than near-copy groups; the 1% threshold is set on each
  test's own clean programs; one run with seed 1337.
