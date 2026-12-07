# Planning notes (planner scratch; facts gathered so far)

## Verified facts (read-only probes, this session)
- Free RAM at probe time: 1.11 GB, free commit 0.75 GB. Two idle python processes running (ids 18604, 45252).
- zig 0.17.1 in .venv (ziglang). libc targets include m68k-linux-musl, sparc-linux-gnu (glibc only, zig cannot link glibc statically), no sh/sh4 libc target.
- cmake present; no make, no sh, no perl. bash.exe = WSL launcher (do not rely on it).
- tools/upx/upx.exe = UPX 5.31 (from .downloads/upx/upx-5.3.1-win64.zip).
- UPX GitHub release assets (api.github.com/repos/upx/upx/releases):
  - v5.3.1 win64 digest sha256:9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04
  - v5.0.2 win64 digest sha256:1cff6d6ee01c404d4a1ae56003056bd4cfa28d0a5cea1d0950daaf872a4facc9
  - v4.2.4 win64 (613368 B), v4.2.2 win64 (612329 B), v3.96 win64 (468845 B), v3.95 win64 (462820 B): no GitHub digest -> pin SHA256 on first download.
  - v3.94: upx394w.zip (420652 B); v3.91: upx391w.zip (362972 B): no digest -> pin.
- Packed rows (probe of data/manifest.csv + files):
  - benign 77: all $Id 5.31 + banner, l_info version 14, PackHeader level 9 (methods 2/3/8/9), "UPX!" x3 or x4.
  - malicious 79 (45 upx, 34 upx-tampered):
    - $Id versions: 3.91 x1, 3.94 x12, 3.95 x2, 3.96 x3, 4.22 x14, 4.24 x5, 5.02 x8; none: 34.
    - l_info version 13 (UPX 3.x) or 14 (4.x/5.x); aarch64 only 14 (4.22, 5.02).
    - PackHeader (method, level): (14,10) 37, (2,8) 11, (8,9) 5, (9,7) 4, (2,10) 2, (14,8) 2, (3,8) 1, no PackHeader 17.
    - Tamper kind A "magic replaced" (17): 0a000000 x14 Tsunami (arm 5, mips 1, mipsel 1, x86 4, x86_64 3), f596a4b5 x1 (mirai mipsel), 59545399 x2 (gafgyt ppc). No $Id, no banner, "UPX!" left 0-1. PackHeader 36 bytes from EOF, sizes intact.
    - Tamper kind B "sizes zeroed, PackHeader gone" (17): Mozi 15 + Mirai 2 on mips/mipsel; 16 truncated (file shorter than LOAD end), 1 complete (cb5c5d92, keeps 3.95 $Id + banner).
    - 1 plain upx without $Id/banner (ace33b0ff620, gafgyt arm, "UPX!" x3).
- Malware per core chip (rows / packed / share): arm 73/12/.164, mips 42/15/.357, mipsel 85/15/.176, ppc 58/9/.155, x86 62/9/.145, x86_64 77/12/.156, aarch64 47/7/.149. Exotic: sh4 25, m68k 25, sparc 22, none packed. Dynamic malware: sh4 1, m68k 2, sparc 5.
- Clean per core chip: 66 = 44 openwrt dynamic + 5 debian-static + 4 zig-musl-opensource + 2 zig-musl-selfbuilt + 11 upx-selfpacked (all EXEC, not PIE).
- Official prebuilt static binaries:
  - busybox.net/downloads/binaries/1.21.1: armv4l..armv7l, i486/i586/i686, m68k, mips, mips64, mipsel, powerpc, sh4, sparc, x86_64 (no aarch64).
  - 1.26.2-defconfig-multiarch: armv4l..armv6l, i686, mips, mipsel, powerpc, sparc, x86_64.
  - 1.28.1-defconfig-multiarch and 1.31.0-defconfig-multiarch-musl: armv5l, armv7l, i486, i686, mips, mipsel, powerpc, sh4, x86_64 (+ others), no aarch64, no m68k/sparc.
  - landley.net/toybox/downloads/binaries/0.8.15: aarch64, armv5l, armv7l, i686, m68k, mips, mipsel, powerpc, sh4, x86_64 (no sparc).
- ELF types of static clean: all EXEC; Debian/zig ones carry PT_TLS; mksh and Week-1 programs do not.

- More official binary listings:
  - busybox.net 1.19.0 and 1.20.0: armv4l..armv6l, i486/i586/i686, m68k, mips, mips64, mipsel, powerpc, sh4, sparc, x86_64.
  - toybox 0.8.9: aarch64, armv5l, armv7l, i686, m68k, mips, mipsel, powerpc, sh4, x86_64 (no sparc).
  - toybox 0.7.3: armv5l, i686, mips, mipsel, powerpc, sh4, x86_64 (no aarch64, m68k, sparc).
  - toybox 0.6.0: armv5l, i686, m68k, mips, mipsel, powerpc, sh4, sparc, x86_64 (no aarch64).
- Workflow tail today: impl-loop (implement + impl-review, max 2, verdict .agents/tasks/improve/impl_review.json) -> eval -> writeup-loop -> commit.
- Tests import scripts via sys.path.insert(0, ROOT/"scripts") (tests/test_import_bazaar.py, tests/test_scan_unpacked.py).
- ingest(path, qdir=None) writes nothing when qdir is None; lift_sample(sample, max_insn=400_000) is the same default dataset.featurize uses.
- tests/test_packing.py::test_real_upx_files_detect_repair_and_match globs samples/benign/upx/**/*__upx and asserts packer == "upx" -> must change once tampered clean copies exist.

- Debian static candidates (Built-Using names a libc), probe of Packages indexes:
  - bookworm arm64: bash-static, busybox-static, cdebootstrap-static, chkrootkit, dar-static, fgetty, ngetty, mksh, sash, supermin, tiny-initramfs-core, tripwire, zsh-static (+ e2fsck-static, gpgv-static without Built-Using).
  - buster mips: bash-static, busybox-static, cdebootstrap-static, chkrootkit, dar-static, fgetty, integrit, mksh, ngetty, prelink, sash, supermin, tiny-initramfs-core, tripwire, util-vserver, zsh-static, zutils.
  - jessie powerpc: few Built-Using fields (cdebootstrap-static, chkrootkit, mksh, sash, zsh-static, zutils); no gpgv-static, no tini; has fgetty, ipsvd, runit, socklog, gatling (no Built-Using in jessie).
  - sh4 ports unstable: bash-static, busybox-static, catatonit, cdebootstrap-static, chkrootkit, dar-static, e2fsck-static, gpgv-static, integrit, liblxc-common, sash, supermin, tini, tini-static, tsocks, zsh-static.
  - m68k ports unstable (Built-Using libc): bash-static, busybox-static, catatonit, cdebootstrap-static, chkrootkit, dar-static (5.4 MB), e2fsck-static, gpgv-static, integrit, sash, supermin, tini, tini-static, tsocks, zsh-static.
  - sparc wheezy (no libc6 dependency, i.e. dietlibc/static): bash-static, busybox-static, cdebootstrap-static, e2fsck-static, fgetty, klibc-utils, minit, ngetty, runit, sash, zsh-static. ipsvd, socklog, gatling are not static there.
  - sh4 extra (Built-Using libc): catatonit, chkrootkit, dar-static, integrit, liblxc-common, supermin, tini, tini-static, tsocks.
- Upstream sources confirmed: masscan tag 1.3.2; mongoose tag 7.24; civetweb tag v1.16; fping tag v5.5; redir v3.3 release asset redir-3.3.tar.xz (+ .md5); tcptunnel tag v0.8; dnsmasq 2.93 (thekelleys.org.uk/dnsmasq/dnsmasq-2.93.tar.xz, .asc only).
- build_static_tools.py fetch() opens tarballs with mode "r:gz" only; .tar.xz needs "r:*".
- Alpine has no mips, mipsel or 32-bit ppc builds, so it cannot serve all 7 core chips.

## Decisions (reasoned; write into plan.md)
- UPX: k = 2 clean packed copies per packed malware original, same chip, same recipe (version, compression flags from PackHeader, tamper kind, replaced magic value, remaining "UPX!" count, $Id/banner kept or wiped). Pooled AND per-chip recipe mix then proportional to malware. 158 packed clean rows on core chips (arm 24, mips 30, mipsel 30, ppc 18, x86 18, x86_64 24, aarch64 14). Retire all 77 UPX 5.31 copies (manifest rows removed, files moved to samples/benign/upx-5.31.bak/, not deleted). Per-chip versions are the chip's own malware versions, so every version used is one that packed that chip. Kind-B method chosen by matching l_info lsize. Packed program chosen by nearest unpacked size, each program packed at most once.
- Tamper kinds: A = magic replaced (+ $Id/banner wiped, sizes intact); B = p_info sizes zeroed + PackHeader zeroed (+ $Id/banner wiped unless source keeps them); S = plain with $Id/banner wiped (1 arm sample). Truncation is NOT mirrored (capture artefact), reported as residual.
- Separability check: scripts/upx_parity_check.py, fields $Id version, years, banner, lver, lfmt, lsize, PackHeader present/method/level, magic, sizes zeroed, UPX! count; pass = TVD <= 0.10 per field, no value on >= 2 rows of one label only, no 5.31 token on clean, grouped-CV depth-3 tree AUROC <= 0.60.
- Clean mix: same program list on every core chip; a program that fails on any core chip is dropped from all core chips. Exotic chips: static only (no dynamic), because dynamic clean is an easy negative through the linkage shortcut (static-only 0.388).
- Reasons: string-token buckets only (LEAD = sys + str_dense + str_tokens, P-code never reaches the detector). Row tokens from the file's own strings filtered by the cached row's non-zero buckets; corpus vocab under .cache/vocab/v8/ (not committed, malware-derived) for absent tokens. phylax scan keeps verdict None (no saved model, no pre-registered threshold).
- FEATs: 001 reasons, 002 zig builds, 003 downloaded static programs, 004 UPX mirror + check, 005 build + vocab + table + manifest check.
