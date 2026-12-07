# Week 4 results: PHYLAX's first real evaluation (7 Dec 2026)

Full numbers: `reports/eval.md`, written by one `phylax eval` run in REAL mode (7 Dec 2026, 13:40
to 14:01, seed 1337) on 1002 rows: 486 clean programs and 516 MalwareBazaar malware rows. Data
checks: `.agents/tasks/real-eval/verify_manifest.out.txt` (all checks passed). Run records:
`.agents/tasks/real-eval/`.

**Safety: no sample was executed.** Files were only read as bytes. The only program started was
`upx -d` (decompression), from `scripts/import_bazaar.py`.

How to read the numbers:
- **detection@1%FPR**: the share of malware caught at the threshold where 1% of the test's clean
  programs raise an alarm. The threshold is read off the test's own ROC curve, so it is set
  knowing the test's clean programs.
- **AUROC**: the chance that a random malware sample scores above a random clean program. 0.5 is a
  coin flip, 1.0 is a perfect ranking.
- **[a, b]**: the 95% confidence interval, from 2000 bootstrap resamples of the test rows.
- **Core chips**: arm, mips, mipsel, ppc, x86, x86_64 and aarch64, the only chips any model trains
  on. **Never-seen chips**: sh4, m68k and sparc, which are only ever tested.

## Headline

- **Leave-one-architecture-out (LOAO)**, the headline test: on a core chip left out of training,
  PHYLAX catches 82.7% of the malware at 1% false alarms: detection@1%FPR 0.827 [0.736, 0.919],
  AUROC 0.989 [0.984, 0.994]. The raw-bytes baseline catches 46.2%: 0.462 [0.369, 0.547], AUROC
  0.929 [0.913, 0.944].
- **Read it next to static-only.** 308 of the 462 clean programs on the core chips are dynamic
  OpenWrt packages, while 407 of the 444 malware rows there are static. When both sides are
  static, PHYLAX catches 38.8%: 0.388 [0.265, 0.617], AUROC 0.903 [0.876, 0.928]. That is below
  raw bytes, 0.688 [0.572, 0.737], AUROC 0.927 [0.906, 0.946]. Part of PHYLAX's LOAO score may
  come from telling static programs from dynamic ones rather than malware from clean code.
  Static-only has only 154 clean programs, and 77 of them are UPX-packed copies of the other 77,
  so 1% false alarms there means 1 or 2 programs.
- **Never-seen chips**: on m68k, SH4 and SPARC, every malware sample scored above every clean
  program of its own chip (PHYLAX AUROC 1.000 [1.000, 1.000] on each chip; raw bytes 0.435, 0.330
  and 0.659). Each chip has only 8 clean programs, so this is a result on small samples. It is not
  "100% detection at 1% false alarms".
- **Random labels sit at chance** for both models (AUROC 0.505 [0.468, 0.542] and 0.501 [0.464,
  0.538]), so no test label leaks into training or scoring.

Before quoting any number, read section 6. The points that matter most:
- **Linkage**: the static-only result above.
- **UPX version**: all 77 packed clean programs carry "UPX 5.31"; no packed malware sample does.
  PHYLAX's string features can see that difference, so a model could learn "UPX 5.31 = clean".
- **Never-seen chips** rest on 8 clean programs each.
- **Held-out-family** has a wide CI: PHYLAX detection 0.541 [0.185, 0.682].
- **Example reasons are not readable yet**: 18 of the 20 shown read "a recurring embedded-string
  pattern".

## 1. What was evaluated

### Clean programs: 486, unchanged

| chips | OpenWrt 23.05.5 packages (dynamic) | Debian static | built by us with zig (darkhttpd, microsocks, Lua, SQLite) | our Week 1 test programs | UPX-packed copies of the 11 static ones | per chip |
|---|---|---|---|---|---|---|
| arm, mips, mipsel, ppc, x86, x86_64, aarch64 | 44 | 5 | 4 | 2 | 11 | 66 |
| sh4, m68k (Debian ports, unstable) | - | 8 | - | - | - | 8 |
| sparc (Debian 7 "wheezy") | - | 8 | - | - | - | 8 |

- Core chips: 462 programs in 61 packages, 308 dynamic and 154 static (77 static programs plus
  their 77 UPX-packed copies).
- Never-seen chips: 8 static Debian programs each: bash-static, busybox, cdebootstrap-static,
  e2fsck.static, gpgv-static, klibc's gunzip, sash and zsh-static. SPARC has klibc's kinit instead
  of gpgv-static.
- The clean rows of `data/manifest.csv` are identical to `data/manifest.pre-malware.bak.csv`.

### Malware: 516 rows from 479 downloads

- Source: MalwareBazaar, 479 ZIPs, all still present (`samples/malicious/bazaar/provenance.csv`).
  464 were imported and 15 excluded (section 2). 52 of the imported packed samples also got an
  **unpacked twin**: a second row holding the bytes `upx -d` recovered, in the same near-copy group.
- Every malicious row carries the approval `self-sourced from MalwareBazaar, approved by Aditya
  Pandey, 2026-12-06`, MalwareBazaar's family, its `first_seen` date, and `collected` = 2026-12-06,
  the download date.
- The chip comes from each file's ELF header. For 29 imported samples it differs from the hint
  the selection used: 19 "mips" picks are little-endian mipsel, 6 "x86" picks are x86-64, and one
  each moved aarch64 to x86-64, arm to mips, mips to arm and x86 to arm. That is why mipsel has 85
  rows and mips 42.

Malicious rows, chip x family (originals + unpacked twins):

|  | mirai | gafgyt | mozi | tsunami | total |
|---|---|---|---|---|---|
| arm | 22 | 21 | 6 | 24 | 73 |
| mips | 13 | 12 | 10 | 7 | 42 |
| mipsel | 36 | 35 | 6 | 8 | 85 |
| ppc | 22 | 33 | 0 | 3 | 58 |
| x86 | 21 | 24 | 0 | 17 | 62 |
| x86_64 | 22 | 28 | 0 | 27 | 77 |
| aarch64 | 20 | 20 | 0 | 7 | 47 |
| sh4 | 10 | 11 | 0 | 4 | 25 |
| m68k | 11 | 11 | 0 | 3 | 25 |
| sparc | 9 | 12 | 0 | 1 | 22 |
| **total** | 186 | 207 | 22 | 101 | 516 |

Malicious rows, chip x packed state ("upx-tampered" is UPX with a damaged header, the usual IoT
malware trick against `upx -d`):

|  | never packed | upx | upx-tampered | unpacked twin | total |
|---|---|---|---|---|---|
| arm | 49 | 7 | 5 | 12 | 73 |
| mips | 23 | 3 | 12 | 4 | 42 |
| mipsel | 63 | 7 | 8 | 7 | 85 |
| ppc | 43 | 7 | 2 | 6 | 58 |
| x86 | 44 | 5 | 4 | 9 | 62 |
| x86_64 | 55 | 9 | 3 | 10 | 77 |
| aarch64 | 36 | 7 | 0 | 4 | 47 |
| sh4 | 25 | 0 | 0 | 0 | 25 |
| m68k | 25 | 0 | 0 | 0 | 25 |
| sparc | 22 | 0 | 0 | 0 | 22 |
| **total** | 385 | 45 | 34 | 52 | 516 |

The full chip x family x packed-state breakdown is in the appendix.

- Linkage: 471 static and 45 dynamic rows (Tsunami 26, Mirai 14, Gafgyt 5). 37 of the dynamic
  rows are on the core chips.
- **Near-copy groups**: 384 groups over the 464 originals. A file joins a group when its TLSH
  distance to any member is at most 50 (single linkage), measured on unpacked content where there
  is any, and across families. Sizes: 338 single files, 28 pairs, 8 groups of 3, 6 of 4, 3 of 5
  and 1 of 7. 19 groups (59 samples) mix MalwareBazaar families, for example `mb-g004` with 4
  Mirai and 3 Gafgyt samples. Twins sit in their original's group. No group spans two chips or
  holds both clean and malicious rows, so every test keeps each group on one side of its split.
- First seen (originals):

| family | originals | first seen | first seen in 2026 |
|---|---|---|---|
| Mirai | 173 | 2022-02-21 to 2026-12-05 | 166 |
| Gafgyt | 184 | 2024-09-22 to 2026-12-03 | 179 |
| Mozi | 22 | 2025-09-18 to 2026-10-03 | 20 |
| Tsunami (2 of them tagged Kaiten) | 85 | 2021-02-23 to 2026-12-03 | 30 |
| **total** | 464 | | 395 (85%) |

MalwareBazaar's API only returns the newest 1,000 entries per family, so older samples could not
be chosen.

## 2. What was left out, and why

| what | samples | detail |
|---|---|---|
| 64-bit PowerPC (PPC64), which PHYLAX does not support | 8 | 6 Mirai, 2 Tsunami; all picked as ppc |
| 64-bit SPARC V9, which PHYLAX does not support | 3 | 2 Mirai, 1 Tsunami; all picked as sparc |
| relocatable object files (ELF type REL): no program headers, entry point 0, not programs | 4 | Tsunami, MIPS, all first seen 2024-11-29 |
| an unpacked twin byte-identical to another selected original | 7 | the twin was not written a second time; the packed sample and the identical original both keep their own rows and metadata, in one group |
| failed feature extraction | 0 | all 1002 rows have `.cache/features/v8/<sha256>.npz` |
| dropped because of label QA | 0 | see section 4 |
| sample files gone missing | 0 | 2044 files under `samples/`, same paths and sizes before the build (13:22) and after the eval (14:03) |

The 15 excluded samples (8 + 3 + 4) are logged with these reasons in
`samples/malicious/bazaar_elf/import_log.csv`, which has one row per downloaded sample. The 7
identical twins are not counted as exclusions, because no sample was lost: their packed originals
are imported.

### Failed unpacks are kept

79 imported originals are UPX-packed: 45 plain and 34 tampered. `upx -d` unpacked 59 of them (42
plain, 17 tampered), giving the 52 twins plus the 7 duplicates above. 20 failed. They stay in the
corpus as packed-only rows (the dataset rule: keep packed samples) and are scored on the packed
file, which is mostly the UPX loader stub. Full hashes are in `import_log.csv`.

| sha256 (first 16) | family | chip | packer | upx's message | executable segment: bytes in the file / size the header claims | instructions lifted |
|---|---|---|---|---|---|---|
| 8a747bf30ed3a4c5 | Gafgyt | aarch64 | upx | `NotPackedException: not packed by UPX` | complete | 356 |
| c5b216241613ca95 | Gafgyt | aarch64 | upx | `NotPackedException: not packed by UPX` | complete | 356 |
| 29a83b42da804b05 | Gafgyt | x86_64 | upx | `NotPackedException: not packed by UPX` | complete | 1019 |
| 2b5950851cbfdee3 | Mirai | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 15168 / 93915 | 0 |
| 154466006bb6ce52 | Mirai | mipsel | upx-tampered | `CantUnpackException: header corrupted 1` | 59136 / 137110 | 86 |
| 1027ce1539f0b5c6 | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 56160 / 135410 | 0 |
| 124089b38eefc443 | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 11265 / 135410 | 1 |
| 2458d6a12fe1cb9b | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 50400 / 135106 | 0 |
| 256c7b398db7372d | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 38880 / 135106 | 0 |
| 573cfbdfcf2196cd | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 99936 / 132514 | 0 |
| 5e010211d9915962 | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 22068 / 135410 | 0 |
| 7c9c63eb35645ffb | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 112320 / 135106 | 0 |
| ac570d51b9e147e0 | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 52744 / 132514 | 4 |
| b359c456029a6421 | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | 15928 / 135410 | 0 |
| cb5c5d9258952910 | Mozi | mips | upx-tampered | `CantUnpackException: header corrupted 1` | complete | 199 |
| 25316823b17af6c8 | Mozi | mipsel | upx-tampered | `CantUnpackException: header corrupted 1` | 43956 / 137110 | 86 |
| 29a5bdb7206c24cf | Mozi | mipsel | upx-tampered | `CantUnpackException: header corrupted 1` | 130304 / 137110 | 86 |
| 5df7f0a214a5c051 | Mozi | mipsel | upx-tampered | `CantUnpackException: header corrupted 1` | 26280 / 137110 | 86 |
| be110eb4352dec64 | Mozi | mipsel | upx-tampered | `CantUnpackException: header corrupted 1` | 96228 / 137110 | 86 |
| db9d54bcb0fea54f | Mozi | mipsel | upx-tampered | `CantUnpackException: header corrupted 1` | 16060 / 137110 | 0 |

- The 17 "header corrupted 1" files (15 Mozi, 2 Mirai) have UPX's size fields zeroed and no
  PackHeader left anywhere, so there is nothing to repair the header from. Rebuilding it would
  mean writing a UPX decompressor, which was out of scope.
- The 3 Gafgyt files have intact UPX 4/5 headers, and upx still refuses them. Why is not known.
- 16 of the 20 are also truncated: the file ends before its executable segment does. 9 of them
  lift no instruction at all (8 Mozi, 1 Mirai), so PHYLAX can only score their strings.
- 15 of the 22 Mozi samples are among the 20, so most Mozi rows are UPX stubs.
- An earlier count of 24 failed unpacks was wrong; the real number is 20. The 24 was 76 - 52,
  which missed 3 packed originals the first import had dropped and the 7 unpacks that matched
  another original.

## 3. Fixes and decisions made before the single run

### The first import was replaced

An earlier session imported the samples at about 02:05 to 02:10 with code that is no longer in
the repo. Its output was set aside, not deleted (`samples/malicious/bazaar_elf.first-import.bak/`,
528 files). The current `scripts/import_bazaar.py` regenerated every malicious row from the ZIPs
and `provenance.csv`. Compared with the first import's 485 rows
(`data/manifest.after-first-import.bak.csv`):
- There are 31 more rows: static-PIE programs that the old program check had dropped as "shared
  library" (next item). 12 of them are on aarch64, which goes from 35 to 47 rows.
- Near-copy groups are formed across families (`mb-g000`, `mb-g001`, ...). The old per-family
  groups (`mb-gafgyt-g000`, ...) could put a Mirai-tagged and a Gafgyt-tagged copy of one bot on
  opposite sides of a split. All 485 kept rows have new group names.
- `collected` is the download date, 2026-12-06, instead of the import date, 2026-12-07, on all 485
  kept rows. The approval wording is unchanged.
- The locked files are exactly the first import's 520 distinct files minus its 4 object files.

The current import code ran three times (05:16, 05:22 and 06:53; the only code edit in between
was a docstring). The second and third runs left `data/manifest.csv`, `label_qa.csv` and
`import_log.csv` byte-identical and rewrote no file. The import stops before writing anything on
a problem that says nothing about the sample itself: a missing or locked ZIP, a read or parse
error, missing approval wording or download date, a SHA256 that is already a clean row, or a
stray or changed file in the output folder.

### Static-PIE counts as a program

Of the 31 files the old check dropped (ELF type DYN without an interpreter), 28 have the DF_1_PIE
flag, a dynamic section with no needed libraries and no soname, and a non-zero entry point. These
are static-PIE executables. The other 3 are UPX-packed with no dynamic section at all, and their
unpacked twins are among the 28. On the clean side, every row is ELF type EXEC or has an
interpreter. The only DYN-without-interpreter files under `samples/benign/` are 28 real shared
libraries (dynamic section, needed libraries, entry point 0, no DF_1_PIE).

The rule, in `phylax/dataset.py` (`non_program_reason`): a file is a program if it is ELF type
EXEC, or has an interpreter, or is type DYN and either has DF_1_PIE or has no dynamic section and
a non-zero entry point. Effect: 31 more malicious rows. No clean row changes class.

### The `bad cast` crash: parse from the bytes object

`lief.ELF.parse(list(data))` turned each file into a Python list of integers about 8 times its
size, and once failed with `RuntimeError: bad cast` while memory was short. Two later full passes
did not reproduce it, so the cause was not proven. `phylax.ingest.parse_elf` now hands LIEF the
bytes object, which LIEF 1.0 accepts and copies. The import stops if a read or a parse raises, so
a transient failure cannot drop a sample silently. That stop fired twice, as designed, in test runs
where the machine had run out of memory.

Parity proof (`.agents/tasks/real-eval/parity_report.json`, 04:08 to 04:44):
- Clean: all 486 files parse identically. Their features, re-extracted with the new parse, are
  array-identical to the cache, and all 486 cached feature files are unchanged. They were still
  unchanged after the build (486 of 486).
- Malware: 490 of 520 distinct files parse identically. 30 differ in one field, the size of the
  executable segment, because the files are shorter than their program header claims. The old
  list parse reported the header's size; the new parse reports the bytes actually present. The
  proof stops on any difference, so it exited 1. The bytes-based parse was then accepted for these
  30 (recorded as decision A in `.agents/tasks/real-eval/parity_truncated_30.md`), because it
  describes what the files hold. Every malware feature was built with it. On 8 of the 30, the old
  parse lifted 0 instructions and the new one lifts 1 to 362.
- The 30 truncated rows are 20 Mozi, 6 Gafgyt and 4 Mirai, all originals, on arm (6), mips (10)
  and mipsel (14). The bytes present are 1.1% to 95% of the claimed size. 16 of them are failed
  unpacks (section 2).

### Harness fixes

| what changed | why |
|---|---|
| The chip-leak pruner, which drops single features that predict the chip, is fitted inside every fold on that fold's training clean programs only. | It was fitted once on all core-chip clean programs, including the chip each LOAO fold holds out. That broke "settings tuned only inside training chips". Now 1 to 79 columns are dropped over the 28 folds. The one pruner fitted on all core-chip clean programs is used only for the never-seen test, chip-blindness and the example reasons, and drops 1 column. |
| Static-only compares static malware with static clean programs. | It used to include the 37 dynamic core-chip malware rows, which linkage alone separates from static clean programs. |
| Held-out-family keeps out of training every other-family sample that shares a near-copy group with the held-out family. | With groups across families, those copies would train on the family under test. 24, 16, 1 and 18 rows were kept out of the Gafgyt, Mirai, Mozi and Tsunami folds. |
| The never-seen test reports AUROC and 95% CIs. | Every test must report both. |
| `phylax build` lists every failure. | It printed only the first 10. |

Tests: 69 passed before this task. 92 pass now (run at 13:36, after the build), including the gate
`tests/test_pipeline.py::test_package_never_executes_anything`. The new static-only and
held-out-family tests fail on the old code.

## 4. Label QA: MalwareBazaar's family against the sample's own strings

`phylax/family_sig.py` looks for published static markers of each family in the bytes. It used
the unpacked bytes for the 59 samples that unpacked. Its verdict is never a feature. Results for
the 464 imported originals (`samples/malicious/bazaar_elf/label_qa.csv`):

| MalwareBazaar family | samples | ok (verifier agrees) | mismatch (verifier names another family) | unclear (too few markers) |
|---|---|---|---|---|
| Mirai | 173 | 60 | 39 | 74 |
| Gafgyt | 184 | 90 | 13 | 81 |
| Mozi | 22 | 0 | 0 | 22 |
| Tsunami | 85 | 36 | 45 | 4 |
| **total** | 464 | 186 | 97 | 181 |

What the verifier found, by MalwareBazaar family (rows) and the family found in the bytes
(columns):

|  | Mirai | Gafgyt | Mozi | Tsunami | unclear |
|---|---|---|---|---|---|
| Mirai | 60 | 34 | 5 | 0 | 74 |
| Gafgyt | 13 | 90 | 0 | 0 | 81 |
| Mozi | 0 | 0 | 0 | 0 | 22 |
| Tsunami | 0 | 45 | 0 | 36 | 4 |

The earlier figures (ok 190, 40 Tsunami confirmed) came from the first import, which still held
the 4 relocatable Tsunami objects, all of them "ok".

**The verifier leans toward Gafgyt.** Five of Gafgyt's nine markers are generic words (PING, PONG,
TCP, UDP, STD) that Tsunami/Kaiten IRC bots also carry, and that show up in many Mirai samples
too. The verdict goes to the family with the most distinct markers, and on a tie to the family
listed first, which puts Gafgyt ahead of Tsunami. In this import, 43 of the 45 Tsunami samples
called Gafgyt matched only
those five words and none of Gafgyt's specific markers (SCANNER, KILLATTK, HTTPFLOOD, GETLOCALIP).
So did 25 of the 34 Mirai samples called Gafgyt, and 57 of the 90 Gafgyt agreements. Relabelling by
this verifier would add errors rather than remove them.

**"Unclear" means the markers did not fire, not that the file is clean.** MalwareBazaar hosts only
malware. 163 of the 181 unclear samples were readable (never packed, or unpacked) and simply carry
too few markers. The other 18 are UPX stubs that could not be unpacked. All 22 Mozi are unclear: 15
are stubs, and the 7 readable ones show no Mozi marker in plaintext.

**How QA was used: as evidence only.** Every imported sample stays malicious, with MalwareBazaar's
family as its family (the 2 Kaiten-tagged samples count as Tsunami, as in selection). The verdicts
are recorded in `label_qa.csv` and `import_log.csv` and reach neither the features nor the splits.
The family label matters only to the held-out-family and train-old/test-new tests, which carry
this label noise.

**The "drop unclear" rule was not applied.** The original dataset rule was that unclear samples
are dropped. Applying it would remove 181 of the 464 originals and 18 of the 52 twins, leaving 317 of
the 516 rows. It would remove every Mozi sample and more than half the rows on aarch64 (47 to 22),
mips (42 to 20) and mipsel (85 to 41). It would also keep mainly samples whose plaintext strings
are readable, which is the evidence PHYLAX's lead string features use, so it would flatter the
results. And it would need a second evaluation run, while this task allowed one. Applying the rule
now means a re-import with the filter and one more `phylax eval`.

## 5. Results

### Every test

| test | rows tested (clean / malware) | PHYLAX detection@1%FPR | PHYLAX AUROC | raw-bytes detection@1%FPR | raw-bytes AUROC |
|---|---|---|---|---|---|
| LOAO | 462 / 444, 7 folds | 0.827 [0.736, 0.919] | 0.989 [0.984, 0.994] | 0.462 [0.369, 0.547] | 0.929 [0.913, 0.944] |
| leave-one-ISA-family-out | 462 / 444, 5 folds | 0.863 [0.784, 0.935] | 0.985 [0.977, 0.992] | 0.027 [0.014, 0.043] | 0.766 [0.734, 0.797] |
| static-only | 154 / 407, 5 folds | 0.388 [0.265, 0.617] | 0.903 [0.876, 0.928] | 0.688 [0.572, 0.737] | 0.927 [0.906, 0.946] |
| held-out-family | 462 / 444, 4 folds | 0.541 [0.185, 0.682] | 0.952 [0.939, 0.963] | 0.300 [0.245, 0.424] | 0.928 [0.912, 0.943] |
| train-old/test-new | 119 / 181, 1 split | 0.895 [0.691, 0.950] | 0.971 [0.950, 0.988] | 0.674 [0.608, 0.812] | 0.934 [0.907, 0.959] |
| packed-vs-unpacked | 119 / 25, 1 split | 0.360 [0.160, 0.560] | 0.826 [0.709, 0.913] | 0.000 [0.000, 0.000] | 0.410 [0.313, 0.503] |
| random-labels | 906 rows with shuffled labels, 5 folds | 0.005 [0.000, 0.018] | 0.505 [0.468, 0.542] | 0.018 [0.007, 0.032] | 0.501 [0.464, 0.538] |

Every test trains on core-chip rows only. The scores come from the folds' test rows, pooled into
one ROC curve per test. The test-set sizes were counted with the harness's own split code on the
manifest (`.agents/tasks/real-eval/writeup_numbers.out.txt`).

In short: PHYLAX beats raw bytes clearly where the chip is new to the model (LOAO,
leave-one-ISA-family-out, never-seen). In the tests that keep every core chip in training, raw
bytes are a strong baseline. There PHYLAX is ahead on held-out-family and train-old/test-new with
overlapping CIs, clearly ahead on packed-vs-unpacked, and behind on static-only, also with
overlapping CIs.

What each test asks, and what it shows:

**LOAO.** Each core chip is held out in turn, and the model trains on the other six. PHYLAX catches
82.7% at 1% false alarms against 46.2% for raw bytes. Linkage may inflate PHYLAX's numbers here
(see static-only).

**Leave-one-ISA-family-out.** MIPS with MIPSel, and x86 with x86-64, are held out together, so no
sibling chip is in training. PHYLAX stays at its LOAO level (0.863; the CIs overlap). Raw bytes
collapse to 0.027 (AUROC 0.766), so their LOAO score leaned on the sibling chip.

**Static-only.** Static malware against static clean programs, in 5 package-grouped folds over all
seven core chips. Every chip is in training, so this is not a cross-chip test. Both models rank
most static malware above most static clean programs (AUROC 0.903 and 0.927). At 1% false alarms
PHYLAX catches 38.8% and raw bytes 68.8%; the CIs overlap (0.572 to 0.617). With 154 clean
programs, the 1% point is set by the one or two highest-scoring clean programs, which is why the
PHYLAX CI is wide (0.265 to 0.617). This is the one test where PHYLAX is behind raw bytes on both
numbers, though the CIs overlap: on static programs alone, with every chip in training, byte
statistics separate malware from clean code at least as well as PHYLAX's features.

**Held-out-family.** Each family is tested while absent from training (173 Gafgyt, 156 Mirai, 22
Mozi and 93 Tsunami rows). PHYLAX's detection is 0.541 with a wide CI, 0.185 to 0.682. The test
says detection falls below LOAO (the top of this CI, 0.682, is under the bottom of LOAO's, 0.736),
but not by how much. AUROC is 0.952 for PHYLAX and 0.928 for raw bytes, and their CIs overlap
(0.939 to 0.943), so PHYLAX is not clearly better here. MalwareBazaar's family labels are noisy
(section 4), so a held-out family may still have relatives in training.

**Train-old/test-new.** Within each family, the older near-copy groups train and the newer ones
test, cut at the family's own median date. PHYLAX scores 0.895 against 0.674 for raw bytes, with
overlapping CIs. The time gaps are short for most families:

| family | cut date | training rows (first seen) | test rows (first seen) |
|---|---|---|---|
| Gafgyt | 2026-06-30 | 98 (2024-09-22 to 2026-06-30) | 80 (2026-07-01 to 2026-12-03) |
| Mirai | 2026-12-03 | 106 (2022-01-18 to 2026-12-03) | 46 (2026-12-04 to 2026-12-05) |
| Mozi | 2026-09-15 | 13 (2025-12-04 to 2026-09-15) | 8 (2026-09-16 to 2026-10-03) |
| Tsunami | 2024-11-29 | 46 (2021-02-23 to 2024-11-29) | 47 (2025-08-21 to 2026-10-27) |

Dates are each near-copy group's earliest `first_seen`. A group that mixes families counts under
the family of its first row, so these ranges differ a little from section 1 (for example, group
`mb-g043` counts as Mirai and holds a Tsunami sample first seen on 2022-01-18). 177 of the 181 test
rows were first seen in 2026. Mirai's test half was first seen on 4 and 5 December 2026, and only
Tsunami spans years. So this test shows stability over days to months, not years.

**Packed-vs-unpacked.** Training holds 343 clean programs (56 of them UPX-packed) and 191 unpacked
malware rows (151 never packed, 40 unpacked twins) from half of the near-copy groups. The test
holds 119 clean programs (21 UPX-packed) and 25 packed malware rows (16 upx, 9 upx-tampered; 8 of
them failed unpacks) from the other half. PHYLAX ranks packed malware above most clean programs
(AUROC 0.826) and catches 0.360 at 1% false alarms. Raw bytes score packed malware below clean
programs (AUROC 0.410, detection 0.000). A likely reason: the only packed files raw bytes saw in
training were clean, so compressed bytes look clean to them. PHYLAX is less fooled by packing, but
the UPX-version shortcut (section 6) can help it here, and with 25 test samples this is the least
precise test.

**Random labels.** The labels are shuffled and the models trained in 5 package-grouped folds. Both
sit at chance: their AUROC CIs contain 0.5, and their detection CIs contain 0.01, the chance level
at 1% false alarms. So no test label leaks into training or scoring. This check cannot catch
shortcuts that follow the real labels, such as linkage or the UPX version.

### Never-seen chips

| chip | benign | malware | PHYLAX detection@1%FPR | PHYLAX false-alarm | raw-bytes detection@1%FPR | raw-bytes false-alarm | PHYLAX detection 95% CI | PHYLAX AUROC [95% CI] | raw-bytes detection 95% CI | raw-bytes AUROC [95% CI] |
|---|---|---|---|---|---|---|---|---|---|---|
| m68k | 8 | 25 | 100.0% | 12.5% | 4.0% | 12.5% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [0.0%, 24.0%] | 0.435 [0.190, 0.690] |
| sh4 | 8 | 25 | 100.0% | 12.5% | 0.0% | 12.5% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [0.0%, 16.0%] | 0.330 [0.105, 0.590] |
| sparc | 8 | 22 | 100.0% | 12.5% | 31.8% | 12.5% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [13.6%, 63.6%] | 0.659 [0.443, 0.852] |

- Both models train on all 906 core-chip rows and are then tested on each never-seen chip against
  that chip's own clean programs.
- The threshold is the 99th percentile of the chip's own 8 clean scores. With 8 programs, that
  percentile falls between the two highest clean scores, so the highest-scoring clean program is
  always above it unless the top two tie. That is why both models show 12.5% false alarms (1 of
  8) on every chip. The column says nothing about either model: 12.5% is the smallest non-zero
  false-alarm rate 8 programs can show.
- The informative number is AUROC. PHYLAX has 1.000 on all three chips: every one of the 72
  malware samples (25 + 25 + 22) scored above all 8 clean programs of its chip. Raw bytes are
  below chance on m68k (0.435) and SH4 (0.330) and weak on SPARC (0.659).
- The samples are small, and the two sides differ in kind. Each chip's clean programs are static
  Debian tools, 6 or 7 of them large (749 KB to 2,299 KB: bash, busybox, zsh, sash, e2fsck, gpgv,
  cdebootstrap).
  The malware on these chips has a median size of 119 KB and none of it is packed. On these small
  samples PHYLAX separates malware from clean programs perfectly on chips it never saw. Whether
  that holds at 1% false alarms needs many more clean programs per chip.

### Calibration

Pooled LOAO predictions (906 core-chip rows), each bin's mean predicted probability against the
observed share of malware:

| predicted prob. | n | mean predicted | observed positive rate |
|---|---|---|---|
| 0.0-0.1 | 424 | 0.012 | 0.026 |
| 0.1-0.2 | 28 | 0.147 | 0.179 |
| 0.2-0.3 | 16 | 0.243 | 0.500 |
| 0.3-0.4 | 5 | 0.335 | 0.600 |
| 0.4-0.5 | 4 | 0.442 | 0.250 |
| 0.5-0.6 | 7 | 0.547 | 0.714 |
| 0.6-0.7 | 7 | 0.655 | 0.857 |
| 0.7-0.8 | 16 | 0.760 | 0.750 |
| 0.8-0.9 | 20 | 0.873 | 1.000 |
| 0.9-1.0 | 379 | 0.981 | 0.984 |

- 803 of the 906 predictions fall in the two outer bins (below 0.1, or 0.9 and above), and there
  predicted and observed are close: 0.012 predicted against 0.026 observed in the lowest bin, and
  0.981 against 0.984 in the highest.
- In the 8 middle bins (103 rows), the observed share is above the predicted one in 6. So a
  mid-range verdict tends to understate the chance of malware. With 4 to 28 rows per bin these
  gaps are noisy.
- This holds for this corpus, where about half the core-chip rows are malware (444 of 906). Where
  malware is rarer, the same score means a lower chance.

### Chip-blindness

A classifier tries to name the chip from each block of the 462 core-chip clean programs, tested on
packages it never saw. Chance (always guess the most common chip) = 14.3%. Lower is better.

| feature block | chip guessed correctly |
|---|---|
| raw bytes (baseline) | 99.8% |
| syscall profile | 32.9% |
| string + shape dense | 87.2% |
| P-code n-grams | 96.3% |
| string tokens | 20.1% |

| chosen blocks | chip guessed correctly |
|---|---|
| before pruning | 31.4% |
| after pruning | 25.8% |

- String tokens (20.1%) and the syscall profile (32.9%) are closest to chance. P-code n-grams,
  the string + shape dense block and raw bytes name the chip almost every time. That is why the
  detector leads with syscalls and strings.
- The chosen blocks (sys + str_dense + str_tokens) reveal the chip 31.4% of the time before
  pruning and 25.8% after. The "after" figure is in-sample: the pruner was fitted on the same
  clean programs the probe tests.
- Week 3 measured 25.2% (syscalls) and 19.5% (string tokens) on 385 clean programs, before the 77
  UPX-packed copies were added, so those numbers are not directly comparable.

### Feature-block ablation (reported, not used)

| block set | mean LOAO detection@1%FPR | gain vs lead | gain 95% CI | added? |
|---|---|---|---|---|
| lead | 87.2% | - | - | (baseline) |
| lead+shape | 85.1% | -2.1% | [-4.6%, +1.8%] | no |
| lead+pcode | 85.2% | -2.0% | [-7.5%, +1.9%] | no |
| lead+shape+pcode | 83.7% | -3.5% | [-8.6%, -0.2%] | no |

Every addition of shape or P-code features lowers mean detection, by 2.0 to 3.5 points; only the
drop for lead+shape+pcode has a CI that excludes zero. So the pre-registered blocks (syscalls +
strings) stand. The blocks were fixed before the run; this table only informs the next version.
Its 87.2% is the mean of seven per-chip detection rates without pruning, so it differs from the
headline 0.827, which is one pooled curve with per-fold pruning.

### Example reasons: a gap

The report's four examples give 20 reasons. 18 read "a recurring embedded-string pattern" and 2
read "embedded HTTP request lines". The string tokens are hashed into 4,096 buckets, so the
explainer cannot say which string it saw. This does not yet meet the goal of top-5 reasons in
plain English.

## 6. Limitations

- **UPX version is a possible shortcut.** All 77 packed clean programs were packed by the UPX in
  `tools/upx` and carry `$Id: UPX 5.31 Copyright (C) 1996-2026 the UPX Team...` plus the UPX
  banner. None of the 79 packed malware originals carries "5.31". 45 carry an older UPX line
  (3.91 once, 3.94 12 times, 3.95 twice, 3.96 three times, 4.22 14 times, 4.24 five times, 5.02
  eight times) and the banner. 34 (33 tampered, 1 plain) carry neither. The string-token features
  take tokens such as `5.31` and `1996-2026` from that line. (`1996-2025` is not specific: the 8
  malware samples packed with UPX 5.02 carry it.) In the cached features, the hashed column of
  `5.31` is set for 54 of the 77 packed clean programs and 15 of the 79 packed malware; other
  tokens share that column. A model can therefore learn "UPX 5.31 = clean". This run did not
  measure whether PHYLAX does. It could help any result involving packed files: packed-vs-unpacked
  most directly, and the false-alarm side of every test, since the 77 packed clean programs are 1
  in 6 of the core-chip clean programs. Checked with
  `.agents/tasks/real-eval/upx_strings_check.py`, which only reads files.
- **Linkage.** 308 of the 462 core-chip clean programs are dynamic, and 407 of the 444 core-chip
  malware rows are static. LOAO, leave-one-ISA-family-out, held-out-family and train-old/test-new
  all mix both. Static-only removes linkage, and PHYLAX drops there (0.388, AUROC 0.903).
- **Few static clean programs.** There are 154 static clean programs on the core chips, and 77 of
  them are the UPX 5.31 copies of the other 77. Static-only's 1% false-alarm point is 1 or 2
  programs.
- **Never-seen chips have 8 clean programs each.** The false-alarm rate moves in steps of 12.5%,
  the threshold sits just below the highest clean score, and the clean programs are mostly large
  static Debian tools, unlike the malware.
- **Held-out-family.** Its PHYLAX CI is wide (0.185 to 0.682). MalwareBazaar's family label
  disagrees with the sample's strings for 97 samples and cannot be checked for 181, and 19
  near-copy groups mix families, so this test is optimistic to an unknown degree.
- **Dates.** 395 of the 464 originals were first seen in 2026 (MalwareBazaar serves the newest 1,000
  per family). In train-old/test-new, 177 of 181 test rows are from 2026 and Mirai's test half
  covers two days.
- **Unpack failures and truncated files.** 20 packed originals could not be unpacked and are scored
  on the packed file. 30 rows are truncated, including 20 of the 22 Mozi. 9 rows lift no
  instruction (8 Mozi, 1 Mirai). Mozi is the most affected family: 15 of its 22 samples are UPX
  stubs.
- **Static-PIE exists only on the malware side.** 31 malicious rows are static-PIE (29 on core
  chips, 12 of aarch64's 47), and no clean program is. A model could use "static-PIE = malicious";
  the effect is bounded by that share (6% of malicious rows, 26% on aarch64).
- **Dynamic malware is rare**: 45 of 516 rows (37 of 444 on the core chips), so detection of
  dynamic malware rests on few samples.
- **CIs resample rows, not near-copy groups.** The 464 originals fall into 384 groups, and twins add
  52 rows to existing groups. Rows in one group are not independent, so the CIs are somewhat too
  narrow.
- **detection@1%FPR sets its threshold on the test's clean programs** (the ROC operating point). A
  threshold fixed in advance would not land exactly on 1% false alarms.
- **Chip-blindness "after pruning" is in-sample**, so 25.8% is optimistic.
- **The ablation is reported, not used.** The blocks were fixed before the run.
- **One run, seed 1337.** Run-to-run variation was not measured.
- **The example reasons are generic** (section 5).

## 7. Still open

- Pack the clean programs with the UPX versions seen in the malware (3.94, 4.22, 5.02 and others),
  or keep UPX's own strings out of the string features, then evaluate once more.
- Add tens of clean programs per never-seen chip before quoting a false-alarm rate there.
- Add static clean programs on the core chips, including static-PIE builds, so static-only has a
  stable 1% point and static-PIE is not malware-only.
- Bootstrap by near-copy group instead of by row.
- Keep a token dictionary next to the hashed string features, so a reason can quote its string.
- Decide whether to apply "drop unclear" (section 4).

## 8. How to reproduce

From `d:\Endeavors\Coding\Projects\Phylax`, one heavy command at a time (two at once froze the
shell on this machine). Logs go to `.agents\tasks\real-eval\`. `cmd /c` is used because PowerShell
5.1's `>` writes UTF-16 files.

1. Import (plan item 12; run at 05:16, and again at 05:22 to prove it is idempotent):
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
   The hash check against the first-import backup and the `Rename-Item` were one-time steps that set
   the first import's output aside. On today's tree the import command alone produces the same files
   again; it stops if the output folder holds a locked file it would not write.

2. Feature build (plan item 14a; 13:24 to 13:33). Before it: no Python process running, at least
   2 GB free RAM and 4 GB free commit (`Get-CimInstance Win32_OperatingSystem`).
```powershell
cmd /c ".venv\Scripts\python.exe -u -m phylax.cli build --workers 2 > .agents\tasks\real-eval\build.out.log 2> .agents\tasks\real-eval\build.err.log"; "exit=$LASTEXITCODE end=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\build.exit
```

3. Evaluation (plan item 14b; 13:40 to 14:01). Before it: the build has finished, nothing else is
   running, and there are at least 3 GB free RAM and 4 GB free commit.
```powershell
cmd /c ".venv\Scripts\python.exe -u -m phylax.cli eval > .agents\tasks\real-eval\eval.out.log 2> .agents\tasks\real-eval\eval.err.log"; "exit=$LASTEXITCODE end=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\eval.exit
```

`python -m phylax.cli build` and `eval` are the README's `phylax build` and `phylax eval`. With no
options, the eval reads `data/manifest.csv`, writes `reports/eval.md` and uses seed 1337, 300 trees
and 2000 bootstrap resamples.

## Appendix: malicious rows by chip, family and packed state

| chip | family | never packed | upx | upx-tampered | unpacked twin | total |
|---|---|---|---|---|---|---|
| arm | Mirai | 14 | 4 | 0 | 4 | 22 |
| arm | Gafgyt | 15 | 3 | 0 | 3 | 21 |
| arm | Mozi | 6 | 0 | 0 | 0 | 6 |
| arm | Tsunami | 14 | 0 | 5 | 5 | 24 |
| mips | Mirai | 10 | 1 | 1 | 1 | 13 |
| mips | Gafgyt | 8 | 2 | 0 | 2 | 12 |
| mips | Mozi | 0 | 0 | 10 | 0 | 10 |
| mips | Tsunami | 5 | 0 | 1 | 1 | 7 |
| mipsel | Mirai | 24 | 5 | 2 | 5 | 36 |
| mipsel | Gafgyt | 32 | 2 | 0 | 1 | 35 |
| mipsel | Mozi | 1 | 0 | 5 | 0 | 6 |
| mipsel | Tsunami | 6 | 0 | 1 | 1 | 8 |
| ppc | Mirai | 19 | 2 | 0 | 1 | 22 |
| ppc | Gafgyt | 21 | 5 | 2 | 5 | 33 |
| ppc | Tsunami | 3 | 0 | 0 | 0 | 3 |
| x86 | Mirai | 19 | 1 | 0 | 1 | 21 |
| x86 | Gafgyt | 16 | 4 | 0 | 4 | 24 |
| x86 | Tsunami | 9 | 0 | 4 | 4 | 17 |
| x86_64 | Mirai | 20 | 1 | 0 | 1 | 22 |
| x86_64 | Gafgyt | 17 | 6 | 0 | 5 | 28 |
| x86_64 | Tsunami | 18 | 2 | 3 | 4 | 27 |
| aarch64 | Mirai | 20 | 0 | 0 | 0 | 20 |
| aarch64 | Gafgyt | 11 | 6 | 0 | 3 | 20 |
| aarch64 | Tsunami | 5 | 1 | 0 | 1 | 7 |
| sh4 | Mirai | 10 | 0 | 0 | 0 | 10 |
| sh4 | Gafgyt | 11 | 0 | 0 | 0 | 11 |
| sh4 | Tsunami | 4 | 0 | 0 | 0 | 4 |
| m68k | Mirai | 11 | 0 | 0 | 0 | 11 |
| m68k | Gafgyt | 11 | 0 | 0 | 0 | 11 |
| m68k | Tsunami | 3 | 0 | 0 | 0 | 3 |
| sparc | Mirai | 9 | 0 | 0 | 0 | 9 |
| sparc | Gafgyt | 12 | 0 | 0 | 0 | 12 |
| sparc | Tsunami | 1 | 0 | 0 | 0 | 1 |
| **all** | Mirai | 156 | 14 | 3 | 13 | 186 |
| **all** | Gafgyt | 154 | 28 | 2 | 23 | 207 |
| **all** | Mozi | 7 | 0 | 15 | 0 | 22 |
| **all** | Tsunami | 68 | 3 | 14 | 16 | 101 |

Chip and family combinations with no rows are left out (Mozi exists only on arm, mips and mipsel).
