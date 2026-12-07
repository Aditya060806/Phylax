# Git restore point (item 1, first commit)

Date: 2026-12-07, about 20:30 local time. Repository: `d:\Endeavors\Coding\Projects\Phylax`,
branch `master` (the system default), no remote, nothing pushed. Git 2.49.0.windows.1. The author
is the user's global git identity.

## What was done

1. `git init` in place. Before it, nothing in the repository had been changed in this run.
2. `git config --local core.autocrlf false`. The system and global git configs set
   `core.autocrlf=true`. With that setting, 134 LF-only files and 8 mixed-ending files among the
   307 staged would come back with CRLF endings after a checkout, so the restore point would not
   return the same bytes. week4_results.md relies on byte equality (for example `Get-FileHash data\manifest.csv`
   in section 8). The local setting stores every file exactly as it is on disk. The system and
   global configs were not touched.
3. `.gitignore` checked and extended (next section).
4. `git add -A`, then the staged list was read file by file and scanned (below), then committed.
   This file and `commit_scan.py` are part of the commit.

## .gitignore

The eight required patterns were already present. `git check-ignore -v` confirms each one:

| required | rule that matches |
|---|---|
| `samples/malicious/` | line 8, `samples/malicious/` |
| `*.locked` | line 9, `*.locked` (any depth) |
| `quarantine/` | line 5, `quarantine/` |
| `.scratch/` | line 16, `.scratch/` (the folder is empty today) |
| `data/bazaar/` | line 15, `data/bazaar/` |
| `tools/` | line 14, `tools/` |
| `.cache/` | line 4, `.cache/` |
| `.venv/` | line 1, `.venv/` |

Added:

- `.claude/settings.local.json`, as the brief asks. It holds per-user Claude Code settings. The
  scan below found no key in it.
- `.pytest_cache/`. It was the only generated folder that was not ignored (5 files).
- `*.npz`. 546 feature caches (10,989,615 bytes) sat under `.agents/tasks/real-eval/parity-cache/`,
  `parity-feat30-new/` and `parity-feat30-old/`, written by the real-eval parity checks. They are
  feature vectors extracted from the sample corpus, malware included, so they count as binary
  corpus files, and they are derived data (the live cache is the ignored `.cache/`, which
  `phylax build` fills). A global pattern also keeps any later feature cache out of commits.

The other existing rules (`samples/benign/`, `samples/benign_bin/`, `samples/malware/`,
`.downloads/`, `__pycache__/`, `*.egg-info/`, `node_modules/`, `web/dist/`) were left as they were.

## What is committed

308 files: the 307 scanned below plus this file.

| area | files | content |
|---|---|---|
| `phylax/` | 21 | package source and `phylax/data/syscalls.json` |
| `scripts/` | 17 | fetch, build, pack and import scripts, `static_tools.lock`, `exotic_static.lock` |
| `tests/` | 11 | test suite |
| `reports/` | 7 | write-ups and `eval.md` |
| `data/` | 4 | `manifest.csv` and three manifest backups |
| `samples/benign_src/` | 2 | C source of the two Week-1 clean test programs (`rosetta.c`, `syscall_probe.c`), used by `scripts/build_benign.ps1`. Source only; the built ELFs in `samples/benign_bin/` stay ignored |
| top level and `configs/` | 4 | `README.md`, `pyproject.toml`, `.gitignore`, `configs/default.yaml` |
| `.agents/` | 242 | run records, text only (about 2.4 MB), including this file and `commit_scan.py` |

## What is ignored, so git cannot restore it

| path | files | bytes | content |
|---|---|---|---|
| `samples/malicious/` | 1,526 | 483,739,616 | MalwareBazaar ZIPs, extracted and unpacked ELFs |
| `samples/benign/` | 502 | 213,379,528 | clean ELF corpus |
| `samples/benign_bin/` | 14 | 13,553,616 | Week-1 test ELFs |
| `.cache/` | 2,312 | 46,009,907 | feature cache |
| `.agents/**/*.npz` | 546 | 10,989,615 | feature vectors written by the real-eval parity checks |
| `.downloads/` | 484 | 99,863,570 | downloaded packages |
| `data/bazaar/` | 14 | 4,739,166 | MalwareBazaar query results and `wanted.csv` |
| `quarantine/` | 1 | 1,138,044 | read-only `.locked` sample copy |
| `tools/` | 3 | 668,148 | build tools |
| `.venv/` | 29,505 | 704,746,965 | Python environment |
| `__pycache__/`, `.pytest_cache/`, `phylax.egg-info/` | 56 | 805,303 | generated files |
| `.claude/settings.local.json` | 1 | 406 | local tool settings |

Items 2 to 4 replace or add files under `samples/`. `git restore` cannot bring those back, so they
need their own backup (or a rebuild from the fetch scripts and their lock files) before anything
there is overwritten.

## Decision: run records, manifest backups and verify_manifest.py

All three are committed as they are, where they are.

**`.agents/` run records.** The write-ups cite them as evidence, so a clone without them would have
broken references:
- `README.md` line 101 and `phylax/data/syscalls.json` cite `.agents/tasks/exotic-clean/summary.md`.
- `reports/week4_results.md` names `.agents/tasks/real-eval/` as its run records (lines 5 to 6) and
  cites `verify_manifest.out.txt` (line 5), `parity_report.json` (line 241),
  `parity_truncated_30.md` (line 249), `writeup_numbers.out.txt` (line 341),
  `upx_strings_check.py` (line 522), and the import, build and eval logs and `verify_manifest.py`
  in its reproduction steps (lines 571 to 603).
- This run's brief puts its own records in `.agents/tasks/improve/`.

The records are text: plans, reviews, verdicts, small read-only check scripts, logs, diffs, file
listings with sample hashes, and `real-eval/baseline/`, the copy of the source taken before the
real-eval task, which that task's review scripts (`review_diff.py`, `review3_diff.py`,
`review_check.py`) compare the tree against. pytest skips dot-folders by default, so the copied
tests there are not collected. Left out of `.agents/`: the 546 `.npz` caches and 3
`.pyc` files.

**Manifest backups** (`data/manifest.pre-malware.bak.csv`, `data/manifest.after-first-import.bak.csv`,
`data/manifest.v6.bak.csv`; 424,862 bytes in total). week4_results.md rests two statements on the
first two: the clean rows of `data/manifest.csv` equal `manifest.pre-malware.bak.csv` (line 65),
and the re-import is compared with `manifest.after-first-import.bak.csv` (lines 199 to 202, and the
hash check on line 579). `manifest.v6.bak.csv` is not cited. It is kept because it is the only copy
of the older 9-column manifest (before the `family`, `packed`, `endian`, `collected`,
`approval_ref` and `first_seen` columns existed), made before git existed. All three hold
metadata only (sha256, path, chip, label, source and similar columns), no sample bytes. From now
on, git history records each version of `data/manifest.csv`.

**`.agents/tasks/real-eval/verify_manifest.py`** is committed in place. week4_results.md runs it
from that path (line 583) and cites its output (line 5). It reads the manifest and sample bytes and
starts nothing. Moving it to `scripts/` would break those references and is not part of a restore
point.

## Scan of the staged files

Tool: `commit_scan.py` in this folder. It reads the staged blobs through `git cat-file`, so it
checks exactly what the commit will hold. It never prints a secret-looking value in full: it shows
the first 4 characters and the length.

Result on the 307 staged files (3,448,067 bytes), before this file was added: PASS, no blocking
finding.

- No ELF, archive, packer, executable, NumPy or SQLite magic, and no embedded ELF header. The only
  files with NUL bytes are 3 UTF-16 text logs written by PowerShell 5.1 redirection
  (`.agents/tasks/malware-import/import.log`, `.agents/tasks/real-eval/seam_check.log`,
  `.agents/tasks/real-eval/verify_manifest.iter1.txt`). They are text and are committed; git shows
  them as binary in diffs.
- No path under `samples/` except the two C sources. No `.npz`, `.pyc`, `.locked`, `.zip` or
  similar file. Nothing from `.cache/`, `tools/`, `quarantine/`, `.downloads/`, `data/bazaar/` or
  `.claude/settings.local.json`.
- 12,377 hex runs of 32 or more characters, every one exactly 64 characters long (SHA-256 digests
  in manifests, listings and logs). None is 48 characters long, the shape of a MalwareBazaar
  Auth-Key, and none has any other length.
- The MalwareBazaar key that the user pasted into the session was also searched for directly, by
  two 8-character fragments from its start and end, passed in an environment variable and written
  nowhere. Neither was found.
- Credential patterns (Auth-Key, API key, secret, password, token, Authorization header, private-key
  block, AWS, GitHub, Slack, Google and `sk-` keys, credentials in URLs, `MB_AUTH_KEY` assignments):
  12 hits, all placeholders in usage text. They are `$env:MB_AUTH_KEY = "<your key>"` in README.md
  line 53 and scripts/bazaar_query.py lines 3 and 57, `"....."` in scripts/fetch_bazaar.py line 19,
  `"your-key"` in scripts/fetch_bazaar.py line 54, and the same lines in the
  `.agents/tasks/real-eval/baseline/` copy. No credential.
- The ignored `.claude/settings.local.json` was scanned separately: no hex run of 32 or more
  characters and no key fragment.

The scan was repeated with this file staged; the commit message records that result.

To repeat it before the second commit:

```powershell
cmd /c ".venv\Scripts\python.exe -I .agents\tasks\improve\commit_scan.py < NUL"        # staged files
cmd /c ".venv\Scripts\python.exe -I .agents\tasks\improve\commit_scan.py HEAD < NUL"   # a commit
```

Set `$env:MB_AUTH_KEY` (the key) or `$env:SCAN_EXTRA_NEEDLES` (comma-separated fragments) to search
for the key itself; the script never prints either value. In this agent shell, git commands without
redirected input (for example `git check-ignore`) hung waiting on the console, so run git and the
scan through `cmd /c "... < NUL"`.

## Using the restore point

The restore point is the first commit in `git log`.

```powershell
git -C d:\Endeavors\Coding\Projects\Phylax log --oneline
git -C d:\Endeavors\Coding\Projects\Phylax diff <sha> -- <path>                # changes since the restore point
git -C d:\Endeavors\Coding\Projects\Phylax restore --source <sha> -- <path>    # bring a file back
```
