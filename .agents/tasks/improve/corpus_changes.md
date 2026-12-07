# Week-5 clean-corpus changes

Every change to the clean (benign) part of `data/manifest.csv` between the week-4 restore point
(git `7f02106`) and the week-5 full feature build. The 516 malicious rows and their files did not
change (checked by `.agents/tasks/improve/verify_manifest_week5.py`: byte-identical to
`data/manifest.week4.bak.csv` and to `7f02106:data/manifest.csv`). FEATURE_VERSION stays `v8`; no
feature-extraction code changed, so every earlier `.npz` cache stays valid. Rows were added only with
`phylax manifest add` and removed only with `scripts/retire_upx531.py` (through
`dataset.read_manifest`/`write_manifest`). No sample was executed; only `zig cc`
(`scripts/build_static_tools.py`) and `tools/upx/<v>/upx.exe` (`scripts/fetch_upx.py --version`,
`scripts/pack_benign.py` on clean programs) started processes.

## Totals

| | week 4 (`7f02106`) | after FEAT-002 (= `data/manifest.week4.bak.csv`) | now |
|---|---|---|---|
| clean rows | 486 | 603 | 605 |
| malware rows | 516 | 516 | 516 |
| all rows | 1002 | 1119 | 1121 |

Per source (clean):

| source | week 4 | now | change | origin |
|---|---|---|---|---|
| openwrt-23.05.5 | 308 | 308 | 0 | unchanged |
| zig-musl-selfbuilt | 14 | 14 | 0 | unchanged |
| zig-musl-opensource | 28 | 63 | +35 | FEAT-002, zig cc builds |
| debian-static | 35 | 63 | +28 | FEAT-002, Debian .debs |
| prebuilt-static | 0 | 12 | +12 | FEAT-002, toybox / busybox binaries |
| debian-ports-static | 0 | 42 | +42 | FEAT-002, Debian ports / archive .debs |
| debian-ports-unstable | 16 | 16 | 0 | unchanged |
| debian-wheezy | 8 | 8 | 0 | unchanged |
| upx-selfpacked | 77 | 0 | -77 | FEAT-003, retired UPX 5.31 copies |
| upx-mirror | 0 | 79 | +79 | FEAT-003, UPX recipe mirror |

Per chip (clean / malware), week 4 -> now: arm 66 -> 77 / 73, mips 66 -> 80 / 42, mipsel 66 -> 80 / 85,
ppc 66 -> 74 / 58, x86 66 -> 74 / 62, x86_64 66 -> 77 / 77, aarch64 66 -> 72 / 47, sh4 8 -> 17 / 25,
m68k 8 -> 17 / 25, sparc 8 -> 37 / 22. The per-chip targets table is `reports/corpus_table.md`.

## 1. zig cc static musl builds (+35 rows, source `zig-musl-opensource`)

`scripts/build_static_tools.py` gained 5 network tools built from source with zig 0.17.1 (`zig cc`,
static musl), each on all 7 core chips (5 x 7 = 35). Source tarball SHA256s are pinned in
`scripts/static_tools.lock`:

| tool | source | sha256 |
|---|---|---|
| mongoose 7.24 | github.com/cesanta/mongoose/archive/refs/tags/7.24.tar.gz | 0b21cc2ac2a094600d58f2bd20d42aa21ce88375adefc32af481fe89997285fb |
| civetweb 1.16 | github.com/civetweb/civetweb/archive/refs/tags/v1.16.tar.gz | f0e471c1bf4e7804a6cfb41ea9d13e7d623b2bcc7bc1e2a4dd54951a24d60285 |
| redir 3.3 | github.com/troglobit/redir/releases/download/v3.3/redir-3.3.tar.xz | 7ce53ac52a24c1b3279b994bfffbd429c44df2db10a4b1a0f54e108604fdae6e |
| tcptunnel 0.8 | github.com/vakuum/tcptunnel/archive/refs/tags/v0.8.tar.gz | 1926e2636d26570035a5a0292c8d7766c4a9af939881121660df0d0d4513ade4 |
| masscan 1.3.2 | github.com/robertdavidgraham/masscan/archive/refs/tags/1.3.2.tar.gz | 0363e82c07e6ceee68a2da48acd0b2807391ead9a396cf9c70b53a2a901e3d5f |

The 4 earlier zig tools (darkhttpd 1.16, microsocks 1.0.4, lua 5.4.7, sqlite 3.46.1; pins unchanged)
stay. No tool failed on a core chip, so none was dropped. Sizes 78 KB - 639 KB (median 208 KB).
Not done: m68k builds. zig 0.17.1 lists `m68k-linux-musl` as a libc target but has no m68k code
generator ("No available targets are compatible with triple m68k-unknown-linux5.10.0-musl"), and
zig has no static musl target for sh4 or sparc.

## 2. Debian static packages (+28 rows, source `debian-static`)

`scripts/fetch_debian_static.py` added `bash-static`, `e2fsck-static`, `cdebootstrap-static` and
`chkrootkit` (its `strings-static`) on all 7 core chips (4 x 7 = 28), next to the earlier
busybox-static, sash, zsh-static and mksh. Releases: bookworm (deb.debian.org) for arm/armel, mipsel,
x86/i386, x86_64/amd64, aarch64/arm64; buster (archive.debian.org) for mips; jessie
(archive.debian.org) for ppc/powerpc. Every .deb is checked in memory against the SHA256 in the
release's package index (0 mismatches). Dropped: `zutils`, dynamic on bookworm (static only on buster
mips and jessie ppc), so it was skipped on every chip to keep the list uniform. Sizes 490 KB - 2.6 MB.

## 3. Prebuilt static multicall binaries (+12 rows, source `prebuilt-static`)

`scripts/fetch_prebuilt_static.py` (new); SHA256 pinned on first download in
`scripts/prebuilt_static.lock` (neither project publishes checksums):

- toybox 0.8.15 (landley.net/toybox/downloads/binaries/0.8.15/) for arm (armv7l), mips, mipsel,
  ppc (powerpc), x86 (i686), x86_64, aarch64, sh4, m68k: 9 rows.
- busybox 1.21.1 (busybox.net/downloads/binaries/1.21.1/) for sh4, m68k, sparc: 3 rows.

Each file was parse-checked as a static program for its chip before it was written. Sizes 768 KB -
1.15 MB.

## 4. Never-seen chips, Debian ports / archive (+42 rows, source `debian-ports-static`)

`scripts/fetch_exotic_static.py` gained 23 pins in `scripts/exotic_static.lock` (the 23 earlier pins
are unchanged). sh4 and m68k come from deb.debian.org/debian-ports (unstable), sparc from
archive.debian.org wheezy.

- sh4 +7 and m68k +7: tini-static 0.19.0-6, catatonit 0.2.1-2+b30, chkrootkit 0.59-2
  (strings-static), integrit 4.1-8 (integrit, i-ls, i-viewdb), tsocks 1.8beta5+ds1-5 (saveme).
- sparc +28: chkrootkit 0.49-4.1+deb7u2, integrit 4.1-1 (x3), tsocks 1.8beta5-9.2, fgetty 0.6-5 (x4),
  ngetty 1.0-1 (x3), minit 0.10-5 (x7), runit 2.1.1-6.2 (x9).
- Pinned but give 0 programs (dynamic on the ports): tini, fgetty, runit on sh4 and m68k. Absent:
  ngetty and minit on sh4/m68k; gpgv-static, tini, tini-static and catatonit on sparc wheezy.
- Sizes 1 KB - 649 KB (median 21 KB); 25 of the 28 sparc rows are under 50 KB (mostly dietlibc builds).
  The sh4/m68k additions are glibc static builds of 463-649 KB, so those chips still have no clean
  program under 50 KB (sh4) or only klibc gunzip at 34 KB (m68k).
- The 28 sparc rows come from archive.debian.org wheezy but carry source `debian-ports-static`, as the
  plan's `manifest add` command named it; the older exotic rows keep `debian-ports-unstable` (sh4/m68k)
  and `debian-wheezy` (sparc).

## 5. Retired: the 77 UPX 5.31 clean copies (-77 rows, source `upx-selfpacked`)

`scripts/retire_upx531.py` removed the 77 `upx-selfpacked` rows (11 per core chip, all packed with
UPX 5.31, a version no malware sample uses, so the `$Id: UPX 5.31` / `1996-2026` strings were a clean-
only shortcut). It first wrote `data/manifest.week4.bak.csv` (the 1119-row manifest after FEAT-002)
and asserted the 516 malicious rows equal it. The files were moved, not deleted, to
`samples/benign/upx-5.31.retired/<chip>/`, each checked against its row SHA256 and for
`$Id: UPX 5.31`. Their old `.npz` caches remain under `.cache/features/v8/` (1198 cache files for 1121
manifest rows) and are not loaded, because `load_matrices` reads only manifest rows.

## 6. Added: UPX recipe mirror (+79 rows, source `upx-mirror`)

`scripts/pack_benign.py` packs one unpacked static clean program per packed malware original, on the
same chip, with the malware's UPX release and method/level, then applies the malware's header edits
(magic replaced, p_info zeroed, PackHeader zeroed, `$Id`/banner zeroed). Truncation of cut-short
malware is not reproduced. Per chip: arm 12, mips 15, mipsel 15, ppc 9, x86 9, x86_64 12, aarch64 7
(= the packed malware count on every chip). Detected as `upx` 45, `upx-tampered` 34, the same split
as their malware.

UPX releases (official Windows builds from github.com/upx/upx/releases), pinned in
`scripts/upx_tools.lock` (zip and exe SHA256; the 5.0.2 and 5.3.1 zips match GitHub's published
digests, the rest were pinned on first download): 3.91 (`upx391w.zip`, d7d4817f...be1b), 3.94
(`upx394w.zip`, 74308db1...d6e8), 3.95 (`upx-3.95-win64.zip`, 5c076f87...56e3), 3.96
(`upx-3.96-win64.zip`, a2655c66...2184), 4.2.2 (`upx-4.2.2-win64.zip`, 7c69b92f...281f), 4.2.4
(`upx-4.2.4-win64.zip`, 22e9ef20...a671), 5.0.2 (`upx-5.0.2-win64.zip`, 1cff6d6e...facc9), 5.3.1
(`upx-5.3.1-win64.zip`, 9ff51d16...af04, used only for unpacking). Twins per release: 3.91 x1, 3.94
x24, 3.95 x22, 3.96 x5, 4.22 x14, 4.24 x5, 5.02 x8.

Evidence: `reports/upx_parity.md` (PASS: per-chip recipe multisets equal, no clean-only field value or
stub token, no `5.31`/`1996-2026`, depth-3 tree leave-one-chip-out AUROC 0.500) and
`reports/upx_roundtrip.md` (plain `upx -d` exact 79/79; repair + `upx -d` exact 62/62 for every twin
that keeps its PackHeader). Residual differences that are reported, not fixed, are listed in
`reports/upx_parity.md` (cut-short malware, UPX loader texts, loader sizes, packed sizes).

## Not applied

The "drop unclear" family rule stays not applied (unchanged decision). No malicious row, file,
family or approval reference changed.
