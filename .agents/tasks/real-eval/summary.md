# Real-eval run summary (7 Dec 2026)

PHYLAX's first real evaluation ran once, in REAL mode, on 1002 rows: 486 clean programs and 516
MalwareBazaar rows (464 originals + 52 unpacked twins). Write-up: `reports/week4_results.md`. Full
numbers: `reports/eval.md` (SHA256 `6E7FEEE6451879880CD52560D895376443B071E5305B57DC8DC737DC9737BE34`).
No sample was executed; only `upx -d` was started, from `scripts/`.

## What ran

| step | when (7 Dec) | took | outcome |
|---|---|---|---|
| plan (`plan.md`) | to 03:26 | | 6 decisions, 15 items |
| harness fixes (FEAT-001) | to 03:46 | | 75 tests passed |
| parity proof (FEAT-002) | 04:08:29 to 04:44:01 | 36 min | clean 486/486 identical (parse, features, cache); 30 truncated malware files differ in segment size; bytes parse accepted (decision A) |
| import, current code | 05:16:30 to 05:19:27 | 3 min | exit 0; 479 read, 464 imported, 15 excluded, 516 rows |
| import again | 05:22:28 to 05:25:52 | 3.4 min | byte-identical outputs, no file rewritten |
| review | 06:34 | | NEEDS_CHANGES, 4 findings (tests for import guards, pruning proof, docstrings, summary text) |
| fixes + import again | to 06:55 | | identical outputs; 92 tests passed |
| review | 13:13 | | APPROVED |
| feature build | 13:24:33 to 13:33:20 | 8 min 47 s | 516 extracted, 0 failures; 486 clean `.npz` unchanged |
| test suite | 13:36:19 to 13:37:39 | 80 s | 92 passed (69 before this task) |
| `phylax eval` | 13:40:49 to 14:01:36 | 20 min 47 s | exit 0, REAL mode, every test present, random labels at chance |
| write-up | after 14:05 | | `reports/week4_results.md`, README status row, this file |

## Results

LOAO detection@1%FPR 0.827 [0.736, 0.919] (AUROC 0.989) against 0.462 [0.369, 0.547] (AUROC 0.929)
for raw bytes. Static-only is the weak spot: 0.388 against 0.688. Never-seen chips: AUROC 1.000 on
m68k, SH4 and SPARC, on 8 clean programs per chip. Random labels: AUROC 0.505 and 0.501.

## Code changed (in place, no git)

`phylax/ingest.py`, `phylax/dataset.py`, `phylax/evaluation.py`, `phylax/cli.py`,
`scripts/import_bazaar.py`, `scripts/fetch_debian_static.py`, `scripts/fetch_exotic_static.py`,
`tests/conftest.py`, `tests/test_dataset.py`, `tests/test_evaluation.py`, `tests/test_cli.py` (new),
`tests/test_import_bazaar.py` (new), `README.md` (Import bullet; status row in the write-up step).
`phylax/features/`, `phylax/lift.py` and FEATURE_VERSION v8 are unchanged.

## Data and backups

- `data/manifest.csv`: 1002 rows (SHA256 `3F1340652C0A8B9743452120842DD42CF001A3725F96CB5DFD7D8AD2D14C00AD`).
  The clean rows equal `data/manifest.pre-malware.bak.csv`.
- `samples/malicious/bazaar_elf/`: 516 read-only `*.bin.locked`, `import_log.csv` (479 rows),
  `label_qa.csv` (464 rows).
- `.cache/features/v8/`: 1002 `.npz`.
- Kept, not needed by anything now: `data/manifest.pre-malware.bak.csv` (the 486 clean rows from
  before any malware), `data/manifest.after-first-import.bak.csv` (971 rows after the first,
  untracked import) and `samples/malicious/bazaar_elf.first-import.bak/` (528 files from that
  import). They can be deleted if you no longer want them.
- Scratch evidence in this folder (parity caches, probes, logs). `parity-feat30-old/` holds
  list-parsed features and must never be copied into `.cache/`.

## Decisions you may want to revisit

- "Drop unclear" was not applied. Applying it leaves 317 of 516 rows and no Mozi, and needs a
  re-import plus a second `phylax eval`.
- Static-PIE files count as programs (+31 malicious rows, none on the clean side).
- Near-copy groups span families (19 mixed groups).
- The 20 failed unpacks are kept as packed-only rows.
- The bytes-based parse was accepted for 30 truncated malware files (decision A).

## Open findings from the results

- All 77 packed clean programs carry "UPX 5.31" and no packed malware does: a shortcut the string
  features can see. Not measured whether the model uses it.
- Static-only (no linkage help) is where PHYLAX is weakest, and it has only 154 clean programs.
- Never-seen chips have 8 clean programs each, so no 1% false-alarm claim is possible there.
- Example reasons are generic ("a recurring embedded-string pattern").

## Machine notes

Memory was the constraint all day. Two full test runs failed with MemoryError or WinError
1450/1455 while the machine was out of memory (once while another project's pytest ran two
processes of about 1.3 GB each); run alone, the suite passed.
Free commit, not free RAM, was the binding limit (1.8 GB free commit with 3.6 GB RAM free at
13:05). Malwarebytes removed no sample file: 2044 files under `samples/` before the build and after
the eval, same paths and sizes.
