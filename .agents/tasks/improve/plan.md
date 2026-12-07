# Implementation Plan — PHYLAX week-5 hardening (items 2–5 + feature build)

This plan is the fallback for the implement loop. The same work is also authored as FEAT
artifacts in `.agents/tasks/improve/` (task.json, context.json, features/FEAT-001..004.json);
if the workflow tail was replaced, the per-FEAT coder steps follow those files and this plan is
the reference. Ordering below is the FEAT order: 1 = FEAT-001, items 2–6 = FEAT-002, items
7–10 = FEAT-003, items 11–15 = FEAT-004, items 16–20 = FEAT-004 integration/build.

Everything runs in place in `d:\Endeavors\Coding\Projects\Phylax`. Python is
`.\.venv\Scripts\python.exe`. Heavy jobs (full build, eval, full pytest) run ONE at a time; check
free RAM first (`(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1MB` GB). FEATURE_VERSION
stays `v8`; feature extraction code (`phylax/features/*`, `phylax/lift.py`, `phylax/ingest.py`
parse) is NOT changed, so every cached `.npz` stays valid. Malicious rows and their files are never
changed. No sample is ever executed; only `upx` (pack/unpack) and `zig cc` start processes, and only
from `scripts/`.

Key decisions (open points resolved with evidence; see `planning_notes.md` for the probes):

- **UPX mirror (item 2).** Retire all 77 UPX-5.31 clean copies (no malware is 5.31, so any 5.31 clean
  copy re-creates the exact shortcut). Replace them with a packed-clean set that mirrors the packed
  malware set **recipe-for-recipe, 1:1 per chip**: for each packed malware original, pack one clean
  static program for the same chip with the same UPX version, compression method/level, tamper kind,
  replaced-magic value, and `$Id`/banner state. This makes the packed-clean recipe multiset equal to
  the packed-malware recipe multiset per chip, so version, banner, header-tampering and the `5.31`
  string token can no longer separate the two. Versions used per chip are exactly that chip's malware
  versions (3.91, 3.94, 3.95, 3.96, 4.22, 4.24, 5.02), each of which demonstrably packed that chip, so
  "older UPX cannot pack this chip" never arises. Truncation is a capture artefact, not packing: it is
  NOT mirrored and is reported as a residual difference.
- **Static clean corpus (item 3).** Same program list on every core chip (a program that fails to
  build/download on any core chip is dropped from all). Backbone is `zig cc` static musl builds (work
  identically on all 7 core chips) plus SHA-pinned downloaded static programs. Network-heavy static
  tools come from zig builds (darkhttpd, microsocks, mongoose, civetweb, redir, tcptunnel) and from
  multicall busybox/toybox. Clean:malware is driven toward 1:1–2:1; because malware counts differ per
  chip (mips 42 … mipsel 85) a single uniform clean count cannot sit inside [1×,2×] for every chip at
  once (mips upper 84 < mipsel lower 85), so the uniform mix is kept and the realised ratio is reported
  per chip with the one or two chips outside the band named.
- **Exotic clean corpus (item 4).** Static only (dynamic clean is an easy negative via the linkage
  shortcut, and exotic malware is static). Add small programs (tini ~10 KB, fgetty/ngetty/minit
  ~20–35 KB, klibc applets) alongside busybox/toybox prebuilt, plus zig m68k builds, to break the
  size confound and make the never-seen false-alarm step finer than 12.5%.
- **Readable reasons (item 5).** Only string-token buckets reach the detector (LEAD = sys + str_dense
  + str_tokens; P-code is never in LEAD), so the 18/20 generic reasons are all `string#<bucket>`.
  Name them from the scored file's OWN strings: re-tokenise the file, group tokens by bucket, and for
  a reported bucket quote the token(s) actually present in that file. No feature vector, dim or
  FEATURE_VERSION changes. `phylax scan` keeps `verdict: None` (there is no saved model and no
  pre-registered threshold; adding one is a new behaviour with no acceptance criteria).

---

## FEAT-001 — Readable example reasons (item 5)

- [ ] 1. Add a read-only helper `tokens_by_bucket(sample, lifted, dim, prefix="s:")` to
      `phylax/features/strings_consts.py` that reproduces the exact token pipeline `extract()` uses
      (`strings()` with the same `exclude`=symbol names and `code_ranges`, then `_TOKEN.findall(s.lower())`)
      and returns `{bucket:int -> collections.Counter(token->count)}` using `hashing.h(prefix+tok, dim)`.
      This is an ADDITIONAL function; `extract()`/`strings()`/`names()` and all returned vectors are
      untouched, so FEATURE_VERSION stays v8 and caches stay valid.
      Files: phylax/features/strings_consts.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_pipeline.py` — passes, including
      `test_package_never_executes_anything` and `test_string_filter_drops_arch_words`.

- [ ] 2. Make verdict reasons name real strings. In `phylax/model.py`, change
      `PhylaxDetector.reasons(self, x, k=5, col_labels=None)` so that when a top feature is a
      `string#<i>` column and `col_labels` has a phrase for that original column index, it uses that
      phrase (e.g. `raises suspicion: an embedded string such as "/bin/busybox"`) instead of the
      generic `describe_feature`. `describe_feature` stays the fallback for every other feature and
      when `col_labels` is None. Do not change which columns are selected or the contribution maths.
      Files: phylax/model.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_model.py` — `test_reasons_returns_five_nonempty_strings`
      still passes (called with no `col_labels`).

- [ ] 3. Build per-row labels at report time. In `phylax/evaluation.py` `_examples(...)`, for each of
      the (up to) 4 example rows, ingest+lift its file (`dataset`/`ingest`/`lift_sample` on
      `all_rows[i].path` under ROOT), call `strings_consts.tokens_by_bucket`, map each string-token
      bucket to its original column index (`block_slices(cfg)["str_tokens"].start + bucket`), pick the
      most frequent token(s) present in that file, and pass the resulting `{col -> phrase}` to
      `det.reasons(..., col_labels=...)`. A file that cannot be read falls back to generic text. Import
      `ingest`/`lift_sample` at module top (pure; no subprocess).
      Files: phylax/evaluation.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_evaluation.py` — all pass, including
      `test_run_harness_real_mode_reports_every_test` and `test_run_harness_writes_report_with_all_tests_and_banner`
      (self-test rows have synthetic paths; they must hit the read-failure fallback without raising).

- [ ] 4. Add a focused test in `tests/test_model.py` (or a new `tests/test_reasons.py`) that builds a
      tiny detector whose top string bucket is known and asserts `reasons(x, col_labels={col: 'an
      embedded string such as "wget"'})` renders the quoted string, and that `col_labels=None` keeps
      the old generic text. Document in `phylax/scan.py` (comment next to `verdict: None`) that scan
      deliberately returns no verdict (no persisted model / threshold).
      Files: tests/test_model.py (or tests/test_reasons.py), phylax/scan.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_model.py tests/test_evaluation.py tests/test_pipeline.py` — all pass.

## FEAT-002 — Expand the static clean corpus (items 3 and 4)

- [ ] 5. Extend `scripts/build_static_tools.py`: add network/static C programs that build with `zig cc`
      from source with no `./configure` — mongoose (cesanta/mongoose 7.24), civetweb (v1.16), redir
      (troglobit v3.3), tcptunnel (vakuum v0.8), and attempt masscan (1.3.2); add any that compile
      cleanly on ALL core targets. Fix `fetch()` to open `.tar.xz`/`.tar.bz2` (use `mode="r:*"`, not
      `"r:gz"`). Add `m68k: "m68k-linux-musl"` to TARGETS so the same tools build for the never-seen
      m68k chip. Pin each new source SHA256 in `scripts/static_tools.lock` on first fetch (the file
      already pins darkhttpd/microsocks/lua/sqlite). A tool that fails on any core chip is removed from
      TOOLS for all chips. Multi-file tools list their sources explicitly, as the existing entries do.
      Files: scripts/build_static_tools.py, scripts/static_tools.lock
      Verify: `cmd /c ".venv\Scripts\python.exe scripts\build_static_tools.py < NUL"` exits 0 and writes
      new ELFs under `samples/benign/selfbuilt/<chip>/`; spot-check with
      `.\.venv\Scripts\python.exe -c "from phylax.ingest import ingest; print(ingest('samples/benign/selfbuilt/arm/mongoose__mongoose').arch.name)"` → `arm`.

- [ ] 6. Expand `scripts/fetch_debian_static.py` PACKAGES with static tools present on every core
      chip's chosen release (bookworm/buster/jessie): add `bash-static`, `e2fsck-static`,
      `cdebootstrap-static`, `chkrootkit`, `zutils` to the existing `busybox-static, sash, zsh-static,
      mksh`; keep the in-memory SHA256-vs-index check; drop (and log) any package missing on a chip so
      the set stays uniform. Keep writing under `samples/benign/debian/<chip>/`.
      Files: scripts/fetch_debian_static.py
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\fetch_debian_static.py < NUL"` exits 0, prints
      a per-chip program list, and reports 0 SHA256 mismatches.

- [ ] 7. Add `scripts/fetch_prebuilt_static.py`: download SHA-pinned prebuilt multicall binaries —
      toybox 0.8.15 (`landley.net/toybox/downloads/binaries/0.8.15/toybox-<arch>`) for all 7 core
      chips (aarch64, armv7l→arm, mips, mipsel, powerpc→ppc, i686→x86, x86_64) and for sh4 and m68k;
      busybox 1.21.1 (`busybox.net/downloads/binaries/1.21.1/busybox-<arch>`) for sh4, m68k and sparc.
      Pin SHA256 in a new `scripts/prebuilt_static.lock` on first download, verify on later runs, write
      only verified ELFs under `samples/benign/prebuilt/<chip>/`, parse-check each with `phylax.ingest`.
      Nothing executed.
      Files: scripts/fetch_prebuilt_static.py, scripts/prebuilt_static.lock
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\fetch_prebuilt_static.py < NUL"` exits 0 and
      writes `toybox-*`/`busybox-*` ELFs; `.\.venv\Scripts\python.exe -c "from phylax.ingest import ingest; print(ingest('samples/benign/prebuilt/aarch64/toybox__toybox').arch.name)"` → `aarch64`.

- [ ] 8. Expand `scripts/fetch_exotic_static.py` PACKAGES for sh4/m68k/sparc with SMALL static tools:
      add `tini`, `tini-static`, `catatonit`, `chkrootkit`, `integrit`, `tsocks` (present on sh4/m68k
      ports) and `fgetty`, `ngetty`, `minit`, `runit` (present on sparc wheezy); keep the existing 8
      and the pin-and-verify logic in `scripts/exotic_static.lock`. A package absent on a chip is
      skipped and logged (the set need NOT be uniform across the three exotic chips).
      Files: scripts/fetch_exotic_static.py, scripts/exotic_static.lock
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\fetch_exotic_static.py < NUL"` exits 0 and
      reports more than 8 programs on each of sh4, m68k, sparc, including files under ~50 KB.

- [ ] 9. Add the new static programs to the manifest (NOT the packed copies yet). Run, for each source
      dir that gained files: `.\.venv\Scripts\phylax.exe manifest add samples\benign\selfbuilt --label
      benign --source zig-musl-opensource`; `... samples\benign\debian --label benign --source
      debian-static`; `... samples\benign\prebuilt --label benign --source prebuilt-static`; `...
      samples\benign\exotic --label benign --source debian-ports-static`. `manifest add` only inserts
      new sha256 rows, so existing rows and all 516 malicious rows are untouched.
      Files: data/manifest.csv (via CLI only; never hand-edited)
      Verify: `.\.venv\Scripts\phylax.exe stats` shows benign counts risen on every core chip and on
      sh4/m68k/sparc; `.\.venv\Scripts\python.exe .agents\tasks\improve\verify_manifest_week5.py`
      (item 18) reports the 516 malicious rows unchanged.

- [ ] 10. Build features only for the newly added rows, as a correctness check (not the full run):
      `cmd /c ".venv\Scripts\python.exe -u -m phylax.cli build --workers 2 < NUL"`. Caching means only
      new rows are processed. Confirm 0 failures in the output.
      Files: .cache/features/v8/*.npz (new files only; gitignored)
      Verify: build output ends with `; 0 failures`; `(Get-ChildItem .cache\features\v8).Count` rose by
      the number of new rows. Run only after confirming ≥2 GB free RAM and no other heavy job running.

## FEAT-003 — UPX version/tamper mirror and separability check (item 2)

- [ ] 11. Download and pin the official UPX releases whose `$Id` prints the malware versions. Add
      `scripts/fetch_upx.py` that downloads the Windows builds — upx-5.3.1-win64.zip (already in
      `.downloads/upx/`, sha256 9ff51d16…af04), upx-5.0.2-win64.zip (1cff6d6e…facc9), upx-4.2.4-win64.zip,
      upx-4.2.2-win64.zip, upx-3.96-win64.zip, upx-3.95-win64.zip, upx394w.zip, upx391w.zip from
      github.com/upx/upx/releases — into `tools/upx/<version>/upx.exe`, pinning SHA256 in a new
      `scripts/upx_tools.lock` (GitHub digests exist only for 5.3.1/5.0.2; the rest are pinned on first
      download). Map malware `$Id` version → release: 4.22→v4.2.2, 4.24→v4.2.4, others verbatim.
      Files: scripts/fetch_upx.py, scripts/upx_tools.lock
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\fetch_upx.py < NUL"` exits 0; every
      `tools/upx/<v>/upx.exe` present and SHA-matched; `tools\upx\3.96\upx.exe --version` prints 3.96.

- [ ] 12. Retire the 5.31 clean copies. Add `scripts/retire_upx531.py` (manifest + file moves only, no
      exec) that: snapshots `data/manifest.csv` → `data/manifest.week4.bak.csv` if absent; asserts the
      516 `malicious` rows equal that snapshot; moves the 77 `samples/benign/upx/**` files to
      `samples/benign/upx-5.31.retired/` (kept, not deleted); removes exactly the 77
      `source=="upx-selfpacked"` benign rows via `dataset.read_manifest`/`write_manifest`; prints the
      removed set. Assert the removed count is 77 and all were under `samples/benign/upx/`.
      Files: scripts/retire_upx531.py, data/manifest.csv, data/manifest.week4.bak.csv (new)
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\retire_upx531.py < NUL"` exits 0 and prints
      "removed 77"; `.\.venv\Scripts\phylax.exe stats` shows the packed benign rows gone.

- [ ] 13. Rewrite `scripts/pack_benign.py` to mirror the malware recipes. Read every packed malicious
      row, capture its recipe with `phylax.packing.detect` + header reads (version from `$Id`; l_info
      version/format bytes; PackHeader method/level; magic value; p_info zeroed?; PackHeader present?;
      `$Id`/banner present?). For each recipe pick an unpacked static benign program on the same chip
      (nearest unpacked size, each program packed at most once), pack it with the matching
      `tools/upx/<version>/upx.exe` at the matching level (`--lzma` when method==14/LZMA), then
      byte-edit the packed output to match the recipe: replace the `UPX!` magic with the captured value
      (kind A, at l_info and in the tail) via the existing `tamper()`; zero p_info sizes and
      blank/zero the PackHeader (kind B); and overwrite the `$Id: UPX …$` line and the
      "This file is packed with the UPX executable packer" banner with zero bytes when the malware
      original has none. Truncation is NOT reproduced. Write to `samples/benign/upx/<chip>/<name>__upx`
      and a recipe sidecar `samples/benign/upx/recipes.json` (gitignored with samples/). Keep
      `reports/upx_roundtrip.md`. Only `upx` is executed.
      Files: scripts/pack_benign.py, reports/upx_roundtrip.md
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\pack_benign.py < NUL"` exits 0; the count of
      `samples/benign/upx/**/*__upx` equals the packed-malware count per chip (arm 12, mips 15,
      mipsel 15, ppc 9, x86 9, x86_64 12, aarch64 7); `reports/upx_roundtrip.md` shows exact round trips
      for the repairable recipes.

- [ ] 14. Add the mirrored packed clean set to the manifest and update the packing tests.
      `.\.venv\Scripts\phylax.exe manifest add samples\benign\upx --label benign --source upx-mirror`.
      Rewrite `tests/test_packing.py::test_real_upx_files_detect_repair_and_match` to iterate the new
      files and assert `detect()` returns the recipe's intended packer ("upx" or "upx-tampered") and
      that magic-replaced / p_info-zeroed copies with an intact PackHeader repair back to a detectable
      UPX; drop the blanket "every file is plain upx" assumption. Add
      `tests/test_packing.py::test_packed_clean_matches_malware_recipes`: no packed clean file contains
      `$Id: UPX 5.31` or `1996-2026`, and the set of `$Id` versions / magic values / banner-present
      flags on packed clean is a subset of those on packed malware (reads files; skips if absent).
      Files: data/manifest.csv (via CLI), tests/test_packing.py
      Verify: `.\.venv\Scripts\python.exe -m pytest -q tests/test_packing.py` — all pass.

- [ ] 15. Add the separability check `scripts/upx_parity_check.py` (read-only) that the write-up cites:
      for every packed row (clean vs malware), extract {`$Id` version, copyright years, banner present,
      l_info version/format, PackHeader present/method/level, magic, p_info-zeroed, `UPX!` count} and
      the UPX-stub string tokens; assert per-chip the clean recipe multiset ⊆ the malware recipe
      multiset, that no version/banner/magic/token appears on packed clean but not packed malware, that
      the `5.31`/`1996-2026` tokens are absent from clean, and fit a group-held-out depth-3 decision
      tree on those fields with target label∈{clean,malware} to show AUROC ≤ ~0.60. Write
      `reports/upx_parity.md`.
      Files: scripts/upx_parity_check.py, reports/upx_parity.md
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\upx_parity_check.py < NUL"` exits 0 and
      `reports/upx_parity.md` records the PASS (AUROC ≤ ~0.60, no clean-only separable value).

## FEAT-004 — Integration, reasons vocab, full build, evidence (prepares eval + write-up)

- [ ] 16. Add the packed-clean rows' features and any still-missing rows to the cache with the single
      full feature build (heavy; run alone after a free-RAM check ≥2 GB):
      `cmd /c ".venv\Scripts\python.exe -u -m phylax.cli build --workers 2 < NUL"`. Caching means only
      uncached rows are processed.
      Files: .cache/features/v8/*.npz (gitignored)
      Verify: build output ends with `; 0 failures`; `.\.venv\Scripts\phylax.exe eval` would find every
      manifest row cached (no "run build first" warning) — do NOT run eval here (separate step).

- [ ] 17. Build the optional reasons token vocab `.cache/vocab/v8/string_tokens.json` (gitignored;
      derived from samples incl. malware) that maps each string-token bucket to its most common token
      across the corpus, as a fallback for `_examples` when a token is not recoverable from a file.
      Add `scripts/build_reason_vocab.py` (read-only over the cache + files). Wire `_examples` to use
      it only when per-file naming (FEAT-001 item 3) yields nothing. This never changes vectors.
      Files: scripts/build_reason_vocab.py, phylax/evaluation.py (vocab lookup only)
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\build_reason_vocab.py < NUL"` exits 0;
      `.\.venv\Scripts\python.exe -m pytest -q tests/test_evaluation.py` passes.

- [ ] 18. Add the week-5 manifest checker `.agents/tasks/improve/verify_manifest_week5.py` (read-only):
      assert the 516 malicious rows are byte-identical to `data/manifest.week4.bak.csv`; assert the
      only benign deltas are the removed 77 `upx-selfpacked` rows and the added `zig-musl-opensource`
      /`debian-static`/`prebuilt-static`/`debian-ports-static`/`upx-mirror` rows; print the per-source
      counts. Keep the week4 checker untouched.
      Files: .agents/tasks/improve/verify_manifest_week5.py
      Verify: `.\.venv\Scripts\python.exe .agents\tasks\improve\verify_manifest_week5.py` exits 0 and
      prints "all checks passed".

- [ ] 19. Add `scripts/corpus_table.py` (read-only) that writes `reports/corpus_table.md`: per chip,
      total clean, distinct static, static network tools, packed clean count and share, malware count,
      clean:malware ratio, and clean size distribution (min/median/max, count under 200 KB) — the table
      the write-up cites, showing the item-3/4 targets met or exactly where and why not (e.g. mips/mipsel
      ratio band, distinct-static shortfall from cross-compilation limits).
      Files: scripts/corpus_table.py, reports/corpus_table.md
      Verify: `cmd /c ".venv\Scripts\python.exe -I scripts\corpus_table.py < NUL"` exits 0 and
      `reports/corpus_table.md` lists all 10 chips.

- [ ] 20. Record every corpus/source change with counts and sources in
      `.agents/tasks/improve/corpus_changes.md` (new/removed programs, versions, SHA-pinned sources, the
      UPX recipe mirror, the exotic additions) and run the full test suite as the final gate (heavy;
      alone): `cmd /c ".venv\Scripts\python.exe -m pytest -q < NUL"`.
      Files: .agents/tasks/improve/corpus_changes.md
      Verify: `.\.venv\Scripts\python.exe -m pytest -q` passes (≥92 tests, including
      `test_package_never_executes_anything`) with no sample executed.

---

## Digest

Build command: `cmd /c ".venv\Scripts\python.exe -u -m phylax.cli build --workers 2 < NUL"`.
Eval command (LATER step, not this plan): `cmd /c ".venv\Scripts\python.exe -u -m phylax.cli eval < NUL"`.
Full tests: `.\.venv\Scripts\python.exe -m pytest -q` — 92 pass today (verified via brief + test read).
Free-RAM gate before any heavy job: `(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1MB` ≥ 2 GB
(seen as low as 1.1 GB this session — pause and ask the orchestrator if it will not rise).

- **phylax/features/strings_consts.py** — ADD `tokens_by_bucket(sample, lifted, dim, prefix="s:")`
  reusing `strings()`+`_TOKEN` (module currently: `names()`, `strings()`, `extract()`, `PATTERNS`,
  `ARCH_WORDS`, `_TOKEN`, `_STR`). Do not touch `extract()`/`strings()`/`names()` output. Covered by
  `tests/test_pipeline.py::test_string_filter_drops_arch_words` and the new reasons test. Verified:
  `extract()` hashes `"s:"+token` into `string_dim=4096` via `hashing.h` (crc32); the UPX line
  tokenises to include `5.31`,`1996-2026` (probe `upx_strings_check.out.txt`).
- **phylax/model.py** — CHANGE `PhylaxDetector.reasons(self, x, k=5)` → add `col_labels=None` and use
  the label for `string#<i>` columns; keep `describe_feature` fallback and the `pred_contrib`
  top-k maths (lines ~`reasons`/`describe_feature`/`REASON_TEMPLATES`). Covered by
  `tests/test_model.py::test_reasons_returns_five_nonempty_strings` + new quoting test. Verified LEAD
  excludes pcode, so only `string#`/named features appear as reasons.
- **phylax/evaluation.py** — CHANGE `_examples(...)` to build `{col->phrase}` from each example file's
  own tokens (import `ingest`,`lift_sample`; synthetic self-test rows must fall back without raising);
  optional vocab lookup (item 17). Covered by `tests/test_evaluation.py::test_run_harness_real_mode_reports_every_test`
  and `::test_run_harness_writes_report_with_all_tests_and_banner`. Verified `_examples` has `all_rows`
  with `.path`; harness builds `reports/eval.md`.
- **phylax/scan.py** — COMMENT only: document `verdict: None` is deliberate (no persisted model/threshold).
  Covered by `tests/test_scan_unpacked.py::test_unpacked_scan_matches_original`.
- **scripts/build_static_tools.py** + **scripts/static_tools.lock** — ADD mongoose/civetweb/redir/
  tcptunnel(/masscan) to TOOLS, fix `fetch()` tar mode to `r:*`, add `m68k` target; pin new SHAs. No
  test today; verified by running the script and `ingest`. zig 0.17.1 present; targets confirmed
  (arm/mips/mipsel/ppc/x86/x86_64/aarch64/m68k musl; sh4/sparc have no static musl).
- **scripts/fetch_debian_static.py** — ADD bash-static/e2fsck-static/cdebootstrap-static/chkrootkit/
  zutils to PACKAGES; keep SHA-vs-index check. Verified these are static on bookworm/buster/jessie
  (index probe). Run-verified.
- **scripts/fetch_prebuilt_static.py** + **scripts/prebuilt_static.lock** (NEW) — toybox 0.8.15 (all 7
  core + sh4/m68k) and busybox 1.21.1 (sh4/m68k/sparc), SHA-pinned. Verified arch coverage from the
  directory listings. Run-verified + `ingest` arch check.
- **scripts/fetch_exotic_static.py** + **scripts/exotic_static.lock** — ADD small static tools
  (tini/tini-static/catatonit/chkrootkit/integrit/tsocks for sh4/m68k; fgetty/ngetty/minit/runit for
  sparc). Verified present/static via the ports+wheezy index probe (tini ~10 KB, fgetty ~24 KB).
- **scripts/fetch_upx.py** + **scripts/upx_tools.lock** (NEW) — pin+fetch UPX 5.3.1/5.0.2/4.2.4/4.2.2/
  3.96/3.95/3.94/3.91 Windows builds. Verified asset names/sizes and the two published digests from
  the GitHub releases API.
- **scripts/retire_upx531.py** (NEW) + **data/manifest.csv** + **data/manifest.week4.bak.csv** (NEW) —
  move the 77 5.31 files to `samples/benign/upx-5.31.retired/`, drop the 77 `upx-selfpacked` rows via
  `dataset.read_manifest`/`write_manifest`, asserting the 516 malicious rows unchanged. Verified there
  are exactly 77 `upx-selfpacked` rows and 79 packed malicious rows (manifest probe).
- **scripts/pack_benign.py** + **reports/upx_roundtrip.md** — rewrite to mirror each packed-malware
  recipe 1:1 per chip onto an unpacked static clean program; reuse `packing.detect`/`tamper`/
  `repair_upx`; blank `$Id`/banner when the malware lacks them. Covered by the rewritten
  `tests/test_packing.py::test_real_upx_files_detect_repair_and_match`. Verified malware recipes:
  versions {3.91:1,3.94:12,3.95:2,3.96:3,4.22:14,4.24:5,5.02:8,none:34}; tamper kinds A (magic→
  0x0a000000×14 / 0xf596a4b5×1 / 0x59545399×2) and B (p_info zeroed + PackHeader gone ×17, 16 of them
  truncated); per-chip packed counts arm12/mips15/mipsel15/ppc9/x869/x86_64 12/aarch64 7 (probe
  `phylax_upx_probe2`).
- **tests/test_packing.py** — rewrite `test_real_upx_files_detect_repair_and_match`; add
  `test_packed_clean_matches_malware_recipes`. Verified the old test asserts every `__upx` is plain
  "upx" (would break on tampered mirrors).
- **scripts/upx_parity_check.py** (NEW) + **reports/upx_parity.md** — separability PASS evidence.
- **scripts/build_reason_vocab.py** (NEW) + **.cache/vocab/v8/string_tokens.json** (gitignored).
- **.agents/tasks/improve/verify_manifest_week5.py** (NEW) — malicious-rows-unchanged + benign-delta check.
- **scripts/corpus_table.py** (NEW) + **reports/corpus_table.md** — per-chip targets table.
- **.agents/tasks/improve/corpus_changes.md** (NEW) — documented change log.

Manifest invariants (all steps): `phylax manifest add`/scripts edit `data/manifest.csv` only through
`dataset.read_manifest`/`write_manifest`; the 516 malicious rows stay byte-identical to
`data/manifest.week4.bak.csv`; `.gitignore` already excludes `samples/`, `tools/`, `.cache/`, `.downloads/`
and `*.npz`, so no sample/binary/cache is committed.
