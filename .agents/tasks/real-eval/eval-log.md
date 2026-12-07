# Evaluation run log (plan item 14b), 2026-12-07

Result: the single full `phylax eval` ran alone, in REAL mode, from 13:40:49 to 14:01:36 (20 min 47 s),
with exit code 0 and an empty stderr. `reports/eval.md` was rewritten at 14:01:36 and contains every test
the brief lists. Random-labels sits at chance for both models, so no leak investigation was needed and
`leak.md` was not written. No code, manifest or feature cache was changed. No sample file disappeared.
The evaluation was not re-run.

All commands ran from `d:\Endeavors\Coding\Projects\Phylax`. Evidence files are in this folder.

## 1. Preflight

| Check | Result |
|---|---|
| Python, pythonw, phylax or pytest process running (`Get-Process`, 13:40:00 and 13:40:42) | none |
| Free physical RAM / free commit (`Get-CimInstance Win32_OperatingSystem`, 13:40:42) | 6.54 GB / 7.37 GB (limits from plan 14b: >= 3.0 GB and >= 4.0 GB). Commit limit 24.25 GB, physical 15.71 GB |
| Earlier reading (13:40:00) | 6.89 GB / 7.49 GB |
| Feature build finished | yes (`features-log.md`: build exit 0 at 13:33:20) |
| `eval.exit` / `eval.out.log` before the start | absent |

Evidence: `eval.preflight.txt`.

## 2. Command

Run with the tool's `run_in_background`, cwd = repo (plan 14b):
```
"start=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\eval.start; cmd /c ".venv\Scripts\python.exe -u -m phylax.cli eval > .agents\tasks\real-eval\eval.out.log 2> .agents\tasks\real-eval\eval.err.log"; "exit=$LASTEXITCODE end=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\eval.exit
```
This is the README's `.\.venv\Scripts\phylax.exe eval` run through `python.exe`; the console script
`phylax` is `phylax.cli:main`. With no options, `cmd_eval` reads `data/manifest.csv`, writes
`reports/eval.md`, uses seed 1337, and `run_harness` runs at production size (300 trees, 2000
bootstrap resamples).

- Start 13:40:49 (`eval.start`), end 14:01:36 (`eval.exit`: `exit=0 end=2026-12-07T14:01:36`).
- Duration: 20 min 47 s. The plan expected 1.5 to 3 h; that estimate came from a run under memory
  pressure (about 1.2 GB free). The free-RAM readings taken while this run was going were 5.88 to
  6.20 GB. The report shows that every fold test ran with per-fold pruning (28 folds, see section 4).
- Processes: pid 42984 was the venv launcher and pid 3804 the interpreter, both started 13:40:49.

## 3. Progress and memory

| Time | Stage (last line of `eval.out.log`) | Free physical | Free commit | Eval process private memory |
|---|---|---|---|---|
| 13:40:42 | preflight, nothing running | 6.54 GB | 7.37 GB | - |
| 13:46:51 | block ablation done; chip-leak pruning | 6.20 GB | 6.08 GB | 1,269 MB |
| 13:47:21 | test 1/7: LOAO | - | - | 1,319 MB |
| 13:56:17 | test 3/7: held-out-family | 5.88 GB | 5.81 GB | 1,340 MB |
| 14:01:36 | finished (summary printed) | 4.12 GB | 5.70 GB | exited |
| 14:03:06 | after the run, no Python running | 4.10 GB | 5.72 GB | - |

The tool shell interrupted several polling calls with `^C`. The evaluation was not affected: pid 3804
stayed alive through every check and exited with code 0. The interrupted calls seem to have kept
running in their shells. Another process, most likely one of those shells, still holds
`eval.memlog.txt` open, so that file could not be read back at the end. The table above was copied
from the tool output and is the record.

## 4. Checks on the output

| Check | Result |
|---|---|
| Exit code / stderr | 0 / `eval.err.log` is 0 bytes |
| REAL mode | `SELF-TEST` occurs 0 times in `reports/eval.md`; "self-test" occurs 0 times in `eval.out.log`; the first progress line is the block ablation, not "self-test mode" |
| Missing-features warning ("manifest rows have no cached features") | absent, so all 1002 rows were used: corpus table 462 benign + 444 malicious on the 7 core chips, never-seen table 24 benign + 72 malware (486 + 516 = 1002) |
| Headings in `reports/eval.md` | Corpus, Model card, Feature blocks (ablation), LOAO, leave-one-ISA-family-out, static-only, held-out-family, train-old/test-new, packed-vs-unpacked, random-labels, Never-seen chips, Calibration, chip-blindness, Example reasons |
| Every test table | PHYLAX and raw-bytes baseline rows, each with detection@1%FPR [95% CI] and AUROC [95% CI]; the text `n/a` occurs 0 times in the report |
| Never-seen table | rows m68k, sh4 and sparc (8 benign each; 25, 25 and 22 malware), each with numeric detection, false-alarm, detection CI and AUROC [CI] for both models |
| Pruning inside folds | model card: 1 to 79 columns dropped over 28 folds (7 LOAO + 5 ISA-family + 5 static-only + 4 held-out-family + 1 train-old/test-new + 1 packed-vs-unpacked + 5 random-labels, which matches the fold builders); the all-core pruner for never-seen, chip-blindness and examples dropped 1 column |
| Random-labels at chance | PHYLAX AUROC 0.505 [0.468, 0.542] and raw-bytes 0.501 [0.464, 0.538]: both CIs contain 0.5. Detection@1%FPR 0.005 [0.000, 0.018] and 0.018 [0.007, 0.032]: both CIs contain 0.01, the chance level at 1% false alarms. No leak, so `leak.md` was not written |
| `reports/eval.md` | 8,927 bytes, written 14:01:36, SHA256 `6E7FEEE6451879880CD52560D895376443B071E5305B57DC8DC737DC9737BE34` |
| `data/manifest.csv` unchanged | SHA256 `3F1340652C0A8B9743452120842DD42CF001A3725F96CB5DFD7D8AD2D14C00AD`, the same as before the run |
| Feature cache | 1002 `.npz` in `.cache/features/v8/`, as before |
| Sample files (14:03) | 2044 files under `samples/`, same paths and sizes as `samples_listing.post-build.txt` (0 differences) |

## 5. Headline numbers as printed (`eval.out.log` and `reports/eval.md`)

- LOAO: PHYLAX detection@1%FPR 0.827 [0.736, 0.919], AUROC 0.989 [0.984, 0.994]; raw-bytes baseline
  0.462 [0.369, 0.547], AUROC 0.929 [0.913, 0.944].
- Random-labels: PHYLAX 0.005 [0.000, 0.018], AUROC 0.505 [0.468, 0.542]; raw-bytes 0.018 [0.007, 0.032],
  AUROC 0.501 [0.464, 0.538].

For the write-up step, without interpretation: on static-only, PHYLAX detection (0.388) is below
raw bytes (0.688). On packed-vs-unpacked, raw-bytes AUROC is 0.410. On the never-seen chips PHYLAX
has AUROC 1.000 [1.000, 1.000] with a 12.5% false alarm (1 of 8 clean programs on each chip). Every
example reason in the report reads "a recurring embedded-string pattern" or "embedded HTTP request
lines".
