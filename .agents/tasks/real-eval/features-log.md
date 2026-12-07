# Feature build log (plan item 14a), 2026-12-07

Result: every one of the 1002 manifest rows (486 benign, 516 malicious) has cached features under
`.cache/features/v8/`. There were 0 build failures. The 486 original benign `.npz` are byte-identical
to `benign_npz_sha256.txt`, no sample file disappeared, and the full test suite passed (92 passed).
No code was changed and `phylax eval` was not run.

All commands ran from `d:\Endeavors\Coding\Projects\Phylax`, one at a time, with no other Python
process running. Evidence files are in this folder (`.agents\tasks\real-eval\`).

## 1. Preflight (13:20 to 13:24)

| Check | Result |
|---|---|
| Python, phylax or pytest process running (`Get-Process`) | none |
| Free RAM / free commit (`Get-CimInstance Win32_OperatingSystem`, 13:24:13) | 7.29 GB / 7.90 GB (limits: RAM >= 2 GB from plan 14a; commit >= 4 GB from review note 4). Commit limit 24.25 GB |
| `verify_manifest.py` | "RESULT: all checks passed"; output byte-identical to the 06:55 run |
| Benign `.npz` against `benign_npz_sha256.txt` | 486 equal, 0 missing, 0 changed |
| Manifest | 1002 rows (486 benign, 516 malicious), 1002 distinct sha256, every row's file present, 0 malicious rows cached yet |
| Cache `.cache/features/v8/` | 486 `.npz`, all benign; their names equal the benign sha256 set |
| Files under `samples/` | 2044, listed with sizes in `samples_listing.pre-build.txt` (479 ZIPs, 516 locked files in `bazaar_elf`, 527 in `bazaar_elf.first-import.bak`) |

Command for the manifest check (about 2 s):
`cmd /c ".venv\Scripts\python.exe -u .agents\tasks\real-eval\verify_manifest.py > .agents\tasks\real-eval\verify_manifest.pre-build.log 2> .agents\tasks\real-eval\verify_manifest.pre-build.err.log"`

The tool shell interrupted this call (`^C`) after the script had finished, so its exit code was not
captured. The script prints "all checks passed" only when it returns 0, and stderr is empty.
Evidence: `build.preflight.txt`, `verify_manifest.pre-build.log`, `benign_npz.pre-build.check.txt`,
`samples_listing.pre-build.txt`.

## 2. Build

Command (plan 14a, run in the background):
```
cmd /c ".venv\Scripts\python.exe -u -m phylax.cli build --workers 2 > .agents\tasks\real-eval\build.out.log 2> .agents\tasks\real-eval\build.err.log"; "exit=$LASTEXITCODE end=$(Get-Date -Format s)" | Set-Content .agents\tasks\real-eval\build.exit
```
This is the README's `.\.venv\Scripts\phylax.exe build` run through `python.exe`: the console script
`phylax` is `phylax.cli:main` in `pyproject.toml`.

- Start 13:24:33, end 13:33:20, so the build took 8 min 47 s. Exit code 0 and `build.err.log` is empty.
- Output: "1002 files in manifest", progress `features 25/516` to `features 516/516`, then
  "PHYLAX matrix (1002, 69702) (3505768 non-zeros), raw baseline (1002, 4096); 0 failures".
  The 486 benign rows were already cached and were skipped. The 516 malicious rows were extracted.
- Memory during the build (13:29:26): free RAM 6.90 GB, free commit 6.92 GB. After the build: 7.21 / 7.79 GB.

## 3. Coverage

| Count | Value |
|---|---|
| Manifest rows | 1002 (486 benign, 516 malicious) |
| `.npz` in `.cache/features/v8/` | 1002 (486 benign from before, 516 written 13:24:33 to 13:33:18) |
| Rows without a `.npz` | 0 |
| `.npz` without a manifest row | 0 |
| Zero-byte `.npz` | 0 |
| `failed` lines in `build.out.log` | 0 |

Failures: none, so there is nothing to list (`build_failures.md` says so). The build loaded all
1002 cached files into the matrices, so every `.npz` is readable.

For the write-up, as information and not as failures: 9 malicious rows lifted 0 instructions
(`n_insn` = 0 in the cached stats). They are 8 Mozi upx-tampered and 1 Mirai upx-tampered, on mips (8)
and mipsel (1). This matches the review's "9 failed unpacks lift no instruction". Their `.npz` exist.
Evidence: `lift_zero_check.py` and `lift_zero_check.log` (they read only the cached stats; exit 0).

## 4. Benign feature files unchanged

`Get-FileHash` (SHA256) of each file listed in `benign_npz_sha256.txt`, after the build (13:34:17):
486 of 486 equal, 0 missing, 0 changed. Evidence: `benign_npz.post-build.check.txt`.

## 5. Sample files

At 13:34, `samples/` again held 2044 files with the same paths and sizes as before the build (0
differences; `samples_listing.post-build.txt`). No sample file disappeared.

## 6. Test suite (after the build)

Command (run in the background, nothing else running; free RAM 7.00 GB, free commit 7.59 GB):
`cmd /c ".venv\Scripts\python.exe -m pytest -q > .agents\tasks\real-eval\features_pytest.log 2>&1"`

- Start 13:36:19, end 13:37:39, exit 0.
- Result: **92 passed, 2 warnings in 79.60 s**. Both warnings are the known sklearn "least populated
  class in y has only 4 members" warning. Evidence: `features_pytest.log` and `.exit`.
- Afterwards the cache still held 1002 `.npz` (newest written 13:33:18), and `data/manifest.csv` was
  unchanged since 06:54:49 (sha256 `3F1340652C0A8B9743452120842DD42CF001A3725F96CB5DFD7D8AD2D14C00AD`).
