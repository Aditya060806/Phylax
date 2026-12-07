# Review — exotic-clean (benign static corpus + syscall verification)

Verdict: **APPROVED**. No blockers.

Repo is not git-initialised, so this is a direct read of the changed files named in
`summary.md`, plus an independent re-verification of the syscall corrections against the
authoritative kernel reference. Recorded build/test evidence was used as-is (not re-run),
per the step prompt.

## What I verified

### Syscall tables — independently re-checked (core deliverable, no automated test covers these three chips)
Fetched the authoritative Linux kernel `syscall.tbl` files (torvalds/linux **v6.12**, the
reference the implementer cites) for sparc, sh and m68k and matched every entry in the three
JSON sub-tables by name/number. Reference copies saved as `ref_sparc.tbl`, `ref_sh.tbl`,
`ref_m68k.tbl` in this task folder.

All 7 corrections are correct, and each "old number really was X" claim holds:

| abi | name | now | confirmed in kernel tbl | old number's real meaning |
|---|---|---|---|---|
| sh4 | openat | 295 | 295 common openat | 286 = request_key ✓ |
| m68k | prctl | 172 | 172 common prctl | 168 = poll ✓ |
| sparc32 | execve | 59 | 59 32 execve | 11 = execv (sunos) ✓ |
| sparc32 | fcntl | 92 | 92 common fcntl | 62 = fstat ✓ |
| sparc32 | getppid | 197 | 197 common getppid | 64 = getpagesize ✓ |
| sparc32 | setsid | 175 | 175 common setsid | 27 = alarm ✓ |
| sparc32 | nanosleep | 249 | 249 32 nanosleep | 250 = mremap ✓ |

Every *unchanged* entry in sh4, m68k and sparc32 was also checked and matches the kernel
table — including the detection-relevant ones (sh4 direct sockets 340–353 + 102 socketcall;
m68k 102 socketcall / 142 _newselect / 247 exit_group / 288 openat; sparc32 206 socketcall /
217 clone / 174 getdents / 230 _newselect / 147 prctl / 188 exit_group / 90 dup2 / 58 readlink).
No invented entries: every JSON number resolves to the same-named syscall in the kernel table.
The unified-naming convention (`_newselect`→select) is applied consistently. The `_note` field
and `README.md` were updated to record the hand cross-check against v6.12 without overclaiming
an automated test. This part is solid.

### Corpus + manifest
- `scripts/fetch_exotic_static.py` is a real fetcher (placeholder mirror triples removed):
  sh4/m68k from `deb.debian.org/debian-ports` unstable, sparc from `archive.debian.org`
  wheezy. Each `.deb` is SHA256-checked against both the pinned value in
  `scripts/exotic_static.lock` and the live `Packages` index; on mismatch the file is
  discarded, never written. Archives are parsed in memory (`ar` + `tar` via stdlib);
  only ELF files with no `PT_INTERP` are written. Nothing is executed — no `subprocess`,
  `os.system`, `exec`, or sample invocation anywhere in the script.
- `data/manifest.csv`: +24 rows, all `label=benign` (grep confirms zero `,malicious,` rows in
  the whole manifest). Per chip: sh4 8, m68k 8, sparc 8; all `linkage=static`; endian
  `little` for sh4, `big` for m68k and sparc. The sparc klibc dedup (gunzip/gzip/zcat are the
  one byte-identical multicall binary `2c9edf2a…`, so 10 files → 8 rows) matches the lock and
  summary.
- SPARC constraint honoured: all sparc rows are `endian=big` from wheezy (32-bit); no sparc64.
  `archs.detect()` rejects `EM_SPARCV9`, and the build recorded 24/24 features with 0 failures,
  so no 64-bit sparc slipped in.
- `FEATURE_VERSION` is still `"v8"` (phylax/dataset.py); `.cache/features/v8` holds 486 `.npz`
  (462 pre-existing + 24 new), so the existing cache was preserved, not invalidated.

### Scope / safety constraints
- Only `phylax/data/syscalls.json` changed inside `phylax/` (data, not code). The malware
  pipeline and eval harness are untouched — corroborated by the recorded green suite and by an
  out-of-date comment left intact in `evaluation.py::_run` ("Chips with only malware … sh4,
  m68k, sparc …"), which an edit to that file would have refreshed. (No VCS, so a byte-level
  diff isn't possible; this is the strongest available corroboration.)
- Recorded evidence relied upon: `pytest -q` → 66 passed; no-exec scan
  `test_package_never_executes_anything` → passed; `build --workers 2` → 486 files, 24/24
  features, 0 failures.

## Design caveat (correctly documented, not a blocker)
Summary §5 flags that `run_harness` derives `core = chips with any benign row`, so adding
benign sh4/m68k/sparc moves them *into* core; future malware for them would then train as core
and drop out of the never-seen per-chip measurement. I confirmed this reading of
`phylax/evaluation.py` (`core = sorted(set(fchips[fy == 0]))`, `never_seen_split` tests
`~core_mask`). This is out of scope here — the brief explicitly forbids touching the eval
harness, and the PROOF OF DONE covers only the corpus + syscalls prerequisite, which is
delivered. The implementer hands the harness change to a later step. No malware exists for
these chips yet (zero malicious rows), so nothing is broken today.

## Non-blocking notes
- The lock file is `scripts/exotic_static.lock`, not the brief's example name
  `static_tools.lock`; the brief said "a lock file like …", so the name is fine.
- `README.md` line ~64 still describes sh4/m68k/sparc as "only ever tested" (malware-selection
  plan); consistent with the harness caveat above and pre-existing, not in scope.

## Conclusion
All five PROOF-OF-DONE items are met, every constraint I could check holds, and the one
technically risky claim (7 syscall edits to a lead feature, untested by CI for these chips) is
independently confirmed correct against kernel v6.12. Partial yield (gpgv-static absent on
wheezy/sparc) is honestly documented and, per the step prompt, is not grounds for changes.
