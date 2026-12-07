# Exotic-chip clean corpus + syscall verification

Task: build a benign static-ELF corpus for the three "never-seen" chips (sh4,
m68k, 32-bit sparc) and verify those three chips' syscall tables. Repo is not
git-initialised; all work done in place with `.\.venv\Scripts\python.exe`.

## Outcome

- **Corpus fetched for all three chips** (none yielded nothing): 26 SHA-verified
  static benign ELFs written, deduped to **24 benign manifest rows** (sh4 8,
  m68k 8, sparc 8), features cached under `.cache/features/v8/` (462 -> 486, 0
  failures). `FEATURE_VERSION` left at `v8`; the existing 462-file cache was not
  invalidated.
- **Syscall tables corrected**: 7 wrong numbers across sh4 (1), m68k (1),
  sparc32 (5), verified against the Linux kernel `syscall.tbl` (torvalds/linux
  v6.12). No numbers left unverified; no entries invented.
- **pytest green** (66 passed), including the no-exec scan over `phylax/`.

One design caveat that the next step must act on is in section 5: adding benign
rows for these chips makes the current eval harness treat them as *core* chips,
so they would drop out of the never-seen test until the harness is changed. That
change is out of scope here ("do not touch the eval harness code").

## 1. Files created / changed

| path | change |
|---|---|
| `scripts/fetch_exotic_static.py` | rewrote the placeholder scaffold into a working fetcher: real mirrors, SHA lock, robust extraction, honest per-chip reporting |
| `scripts/exotic_static.lock` | **new** — pins sha256 + size + source URL + .deb name for all 23 downloaded packages |
| `phylax/data/syscalls.json` | corrected 7 syscall numbers (sh4/m68k/sparc32) + refreshed the `_note` caveat |
| `README.md` | updated the "sh4, m68k and sparc are not yet verified" note to record the kernel cross-check |
| `data/manifest.csv` | +24 benign rows (via `phylax manifest add`, not hand-edited) |
| `samples/benign/exotic/{sh4,m68k,sparc}/*` | **new** — 26 static benign ELF programs (8 + 8 + 10 files) |
| `.cache/features/v8/*.npz` | **new** — 24 cached feature vectors for the new rows |
| `.downloads/exotic/*` | **new** — cached verified `.deb` files (kept for reproducible reruns) |
| `.agents/tasks/exotic-clean/summary.md` | this file |

No `phylax/**/*.py` file was changed (only `phylax/data/syscalls.json`, which is
data), so the no-exec scan is unaffected. The malware pipeline and the eval
harness code were not touched.

## 2. Benign corpus fetched (per chip)

Sources (all official Debian archives; each `.deb` SHA256-verified against the
live `Packages` index on first fetch, then pinned):

- **sh4** — `https://deb.debian.org/debian-ports`, release `unstable`, arch `sh4`
  (Debian ports architecture, little-endian ELF32 SuperH).
- **m68k** — `https://deb.debian.org/debian-ports`, release `unstable`, arch `m68k`
  (Debian ports architecture, big-endian ELF32 68k).
- **sparc** — `https://archive.debian.org/debian`, release `wheezy`, arch `sparc`
  (last Debian release carrying 32-bit sparc; big-endian ELF32). 64-bit sparc64
  from debian-ports was deliberately not used: `phylax.archs.detect()` only
  accepts 32-bit SPARC (`EM_SPARC`/`EM_SPARC32PLUS`), not `EM_SPARCV9`.

Every fetched file was independently re-checked with `phylax.ingest`: all 26 are
ELF32, statically linked (no `PT_INTERP`), correct endianness, and detected as
the expected chip (sh4 / m68k / sparc). Zero mismatches.

Full pins (sha256 + source URL) are in `scripts/exotic_static.lock`. Summary:

### sh4 (debian-ports/unstable) — 8 packages, 8 ELFs, 8 rows
| package | .deb version | sha256 |
|---|---|---|
| busybox-static | 1.38.0-3 | `5ece2e489cd2d9f9b7fc29987c549fda1c8d319b0ce0203635d565df19ac45f5` |
| bash-static | 5.3-4 | `51eb913f365db4f1c90a817e5dda54c5c9d28ddd5d7e3d241d7f55f0c5051953` |
| zsh-static | 5.9.2-1 | `53248b12d154a08fd0ea933e237d31cceca2615103ec68afa54ecccff07ef8db` |
| sash | 3.8-7+b30 | `6ccce17b47e3e11e268cdb0cf1dab9d222dbdcf462dd3e111e40a25cc091ff9b` |
| klibc-utils | 2.0.14-1+b2 | `05cd09702652b4bb4fab654b58d2b5b2a9d9ab06fc5ecf1f0d895614b739ceb8` |
| e2fsck-static | 1.47.4-1+b3 | `4949f28b253da02778681b941cdc9f1bb0608ccfd3fd6b9ef74a0f8870e85adc` |
| gpgv-static | 2.4.9-9 | `f2ac9bee4b648bf1086d6b6489b741229198487c22e97cf7b4f32229a160fe3c` |
| cdebootstrap-static | 0.7.9+nmu1 | `742add3e9ac8661377a77515c094bcd98d7af9d0b4039d33da3483edf60749f6` |

### m68k (debian-ports/unstable) — 8 packages, 8 ELFs, 8 rows
| package | .deb version | sha256 |
|---|---|---|
| busybox-static | 1.38.0-3 | `4fb7f78eb996019f2a484ec6b4ec5b5ccf2103961c18d678eb1091ff85ed9bc5` |
| bash-static | 5.3-4 | `12f21d7a3aad97d531aaa10eee7c8adb38001b3e21ab180a3750a304779ccc46` |
| zsh-static | 5.9.2-1 | `92a2b896d61e4bdd802ebe71f8d6389bdd117c239a3f71c0d8767a8c8d38e9d8` |
| sash | 3.8-7+b30 | `5f7a01d9306034773efd82478a26b0e502355b64f3251d3a29c203c3770367e4` |
| klibc-utils | 2.0.14-1+b2 | `b05b97902c53ce1827dd16dc29463c87d585b161698953c02ccd91a949c49ed1` |
| e2fsck-static | 1.47.4-1+b3 | `269662367bee18b9cf0b53cf183f054e7fe03838c2c01aac1bfef29b4408d8da` |
| gpgv-static | 2.4.9-9 | `4d475ef28d69cad6ba2be6423ec0d677c593da167a35067e221f07c81903da59` |
| cdebootstrap-static | 0.7.9+nmu1 | `1748ee596247998fda739eca8053a8ffbb22d7649b84488d52edb6078bbec207` |

### sparc (debian/wheezy, archive.debian.org) — 7 packages, 10 ELFs, 8 rows
| package | .deb version | sha256 |
|---|---|---|
| busybox-static | 1.20.0-7 | `fc6eb9727c655f0708ac1ceb424938c1b834714416fdcb0beb3fe4e2df2d0c51` |
| bash-static | 4.2+dfsg-0.1+deb7u3 | `46965e7ea8d3fb3d1d4cbcb90e35225532d5400c0299d356b9db54fa9efab6ba` |
| zsh-static | 4.3.17-1 | `cc7024fb57ab33897435878a36cada2722c2ff86d3e6514fd47d78e444f8ce3a` |
| sash | 3.7-12 | `74e50556547ede87b209b78c32c59dcd58a1278d06dd66796904b1d5a918521a` |
| klibc-utils | 2.0.1-3.1 | `805223728d580e2fce3a87d2c255fb5d3a4d02f509f4e27db1a1c7a29ecd3cca` |
| e2fsck-static | 1.42.5-1.1+deb7u1 | `8f9905cecd01933319f7c4be215dcab8ece8d34f2c3f2142cba529f1217ecbe7` |
| cdebootstrap-static | 0.5.9 | `0f227452fb56739983560b8210aecb17bd0e46c220bdcffb697141bf510ee416` |

**Yield notes (honest):**

- Every chip produced a real corpus; **no chip yielded nothing.**
- `busybox-static` is the strongest "hard negative" on every chip: a single
  static binary carrying networking applets (wget, nc, telnet, ping, ifconfig,
  route, ...). The shells (bash-static, zsh-static, sash) add static programs
  with their own networking (bash `/dev/tcp`, zsh `ztcp`); klibc-utils adds
  small static tools including network/boot helpers (`kinit`, and on other
  klibc builds `ipconfig`/`nfsmount`).
- **`gpgv-static` is not packaged for wheezy/sparc** — it exists only on the
  ports chips (sh4, m68k). That is the only requested package missing on any
  chip; sparc still got 7 of 8 packages.
- **Dedup:** sparc `klibc-utils` ships 4 separate static binaries
  (`gunzip`, `gzip`, `zcat`, `kinit`); `gunzip`/`gzip`/`zcat` are the same
  byte-identical multicall binary (`2c9edf2a…`), so the manifest keeps 1 of them
  + `kinit` = 2 unique rows. That is why sparc has 10 files on disk but 8
  manifest rows. The ports chips' `klibc-utils` packaged most utilities as
  symlinks (not regular files), so they contributed 1 ELF each there.
- **Download total:** 16.2 MB, 23 `.deb` packages, 0 SHA256 mismatches.
- Pinning: on a rerun the fetcher re-checks every download against
  `scripts/exotic_static.lock` (reproducible even though `unstable` rolls
  forward) and reuses the cached `.deb` in `.downloads/exotic/`. Modern
  debian-ports `.deb`s use `data.tar.xz` and wheezy uses `data.tar.gz`, both
  read by the stdlib; the fetcher also skips (without crashing) any future
  `data.tar.zst` package if `zstandard` is not installed.

## 3. Syscall-table verification

**Authoritative reference:** the Linux kernel `syscall.tbl` files, pinned to tag
**torvalds/linux v6.12** (these generate the kernel's syscall ABI and never
change number->name once assigned):

- `arch/sh/kernel/syscalls/syscall.tbl` (abi `common`)
- `arch/m68k/kernel/syscalls/syscall.tbl` (abi `common`)
- `arch/sparc/kernel/syscalls/syscall.tbl` (abi columns `common` + `32` for the
  32-bit sparc ABI)

**Method:** every entry in each of the three JSON sub-tables was matched by name
against the kernel table (respecting the project's unified naming, e.g.
`_newselect` -> `select`). Each correction below was double-checked by locating
both the JSON number and the correct number in the kernel table.

**Corrections applied (7 numbers):**

| abi | name | was | now | the old number is really |
|---|---|---|---|---|
| sh4 | openat | 286 | **295** | `request_key` on sh |
| m68k | prctl | 168 | **172** | `poll` on m68k |
| sparc32 | execve | 11 | **59** | `execv` (SunOS-compat) on sparc |
| sparc32 | fcntl | 62 | **92** | `fstat` on sparc |
| sparc32 | getppid | 64 | **197** | `getpagesize` on sparc |
| sparc32 | setsid | 27 | **175** | `alarm` on sparc |
| sparc32 | nanosleep | 250 | **249** | `mremap` on sparc |

These matter for detection: `execve`, `fcntl`, `setsid`, `getppid` and the
network path are exactly the syscalls the lead feature relies on, and sparc had
several taken from the i386-style layout (e.g. `execve`=11, `getppid`=64) that
simply do not hold on SPARC's SunOS-derived numbering.

**Entries confirmed already correct (no change):**

- sh4: all other 35 entries, incl. the direct socket calls 340 socket / 341
  bind / 342 connect / 343 listen / 344 accept / 345 getsockname / 349 sendto /
  351 recvfrom / 353 setsockopt, and 102 socketcall, 172 prctl, 252 exit_group.
- m68k: all other 27 entries, incl. 102 socketcall, 142 `_newselect`->select,
  247 exit_group, 288 openat.
- sparc32: all other 21 entries, incl. 206 socketcall, 230 `_newselect`->select,
  174 getdents, 217 clone, 7 wait4, 90 dup2, 147 prctl, 188 exit_group.

**Left unverified / invented: none.** Every existing entry was checked against
the kernel table; nothing was left in doubt and no new syscalls were added.
After the edit the JSON was re-parsed and each sub-table's set of (number, name)
pairs was asserted to differ from the original by exactly these 7 edits.

**Scope note on coverage (not a change):** m68k and sparc32 reach the socket
layer through `socketcall` (102 / 206) and have no direct `socket`/`connect`
entries in the JSON; the kernel does define direct socket syscalls on these
arches (e.g. m68k 356 socket, sparc 97 socket). Those were intentionally *not*
added here (the brief said correct wrong numbers, do not invent entries); it is
recorded as a possible future enrichment if direct socket calls are seen in
exotic malware.

## 4. Commands run and results

All with `.\.venv\Scripts\python.exe` (Python 3.12.10, lief 1.0.0), from repo
root, each run once.

1. **Fetch** — `.\.venv\Scripts\python.exe -I scripts\fetch_exotic_static.py`
   -> `Total: 16.2 MB downloaded, 26 static ELF files under samples/benign/exotic`;
   per chip sh4 8 / m68k 8 / sparc 10; `gpgv-static not in wheezy/sparc`; 0 mismatches.

2. **Manifest add** (once per chip dir, sources `debian-ports-unstable` for
   sh4/m68k and `debian-wheezy` for sparc):
   `phylax manifest add samples\benign\exotic\sh4 --label benign --source debian-ports-unstable` -> 8 found, 8 new;
   `...\m68k ...` -> 8 found, 8 new; `...\sparc ... --source debian-wheezy` -> 10 found, 8 new (2 deduped by sha256).

3. **Build (features)** — `.\.venv\Scripts\python.exe -m phylax.cli build --workers 2`
   -> `486 files in manifest` / `features 24/24` /
   `PHYLAX matrix (486, 69702) (1682879 non-zeros), raw baseline (486, 4096); 0 failures`.
   (2 workers per the memory constraint; `FEATURE_VERSION` unchanged at `v8`.)

4. **Lightweight confirmation** — `.\.venv\Scripts\python.exe -m phylax.cli stats`
   now shows benign rows `sh4 8`, `m68k 8`, `sparc 8` (all static); `.cache/features/v8`
   contains 486 `.npz` files.

5. **Tests** — `.\.venv\Scripts\python.exe -m pytest -q`
   -> `66 passed, 2 warnings in 96.95s`. The 2 warnings are a pre-existing
   sklearn `n_splits` note in `test_random_labels_auroc_ci_includes_half`,
   unrelated to this work.

6. **No-exec scan over `phylax/` (called out explicitly)** —
   `.\.venv\Scripts\python.exe -m pytest tests/test_pipeline.py::test_package_never_executes_anything -v`
   -> `1 passed`.

The full `phylax eval` was **not** run (per the brief: ~65 min, memory-heavy,
may run elsewhere). No sample was ever executed.

## 5. Design caveat the never-seen eval needs before it uses this data

The brief's motivation was to turn the never-seen test into a true per-chip
false-alarm measurement. The corpus prerequisite is now done, but the current
harness will not use it as-is, and the harness is explicitly out of scope here:

- `phylax/evaluation.py::run_harness` computes
  `core = sorted(set(fchips[fy == 0]))`, i.e. **"core" = every chip that has at
  least one benign row.** Adding benign sh4/m68k/sparc moves those three chips
  *into* core.
- `never_seen_split` defines the never-seen set as malware on chips **not** in
  core (`exotic_pos = (y==1) & ~core_mask`). Once sh4/m68k/sparc are core, any
  future malware for them is treated as core (trained on), and the never-seen
  section reports nothing for them.
- The threshold in `_never_seen` is still a single quantile over pooled core
  benign (`neg = s[y[te]==0]`), not a per-chip threshold.

So to realise "a true per-chip false-alarm rate on never-seen chips," a later
eval-harness change is required: keep the exotic chips out of `core` (e.g. a
fixed core list, or define never-seen by malware-only presence) and compute the
alarm threshold from each exotic chip's own benign. No malware exists in the
corpus yet (`malicious = 0` everywhere), so this is forward-looking and nothing
is broken today; it is flagged so the harness step can act on it.

## 6. Constraints honored

- Benign programs only; no sample executed; no API key used; nothing malicious
  downloaded.
- `FEATURE_VERSION` kept at `v8`; the existing 462-file cache was not touched
  (only 24 new `.npz` added).
- Fetchers live in `scripts/` (outside the `phylax` package); the no-exec scan
  over `phylax/` stays green.
- Malware pipeline and eval harness code untouched.
- Repo treated as non-git: edited files in place, no git/worktree/commit.
