"""Fetch statically linked benign programs from Debian, one set per chip.

Why: IoT malware is almost always statically linked, while firmware packages
are dynamic. Without static benign programs a detector could learn
"static = malicious". These packages ship static builds of everyday tools.

Sources (official Debian archives; older releases for chips Debian dropped):
  bookworm (12): armel, mipsel, i386, amd64, arm64  - deb.debian.org
  buster (10):   mips (32-bit big-endian)          - archive.debian.org
  jessie (8):    powerpc (32-bit)                  - archive.debian.org
Every .deb is checked against the SHA256 in the release's package index.

Every chip gets the same package list: a package that is missing from any
chip's release, fails its SHA256 check there, or has no statically linked
program there is skipped on every chip and the reason is printed.
A program file already in the corpus is never overwritten with different
bytes (that happens only if a release's index moved to a newer build).

Archives are parsed in memory; only statically linked ELF files are written,
under names we choose. Nothing is executed. Run with: python -I scripts/fetch_debian_static.py
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import lzma
import re
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

UA = {"User-Agent": "phylax-benign-corpus-fetcher/0.1"}
MIRRORS = {
    #  chip      (base url,                         release,   debian arch)
    "arm":     ("https://deb.debian.org/debian",     "bookworm", "armel"),
    "mipsel":  ("https://deb.debian.org/debian",     "bookworm", "mipsel"),
    "x86":     ("https://deb.debian.org/debian",     "bookworm", "i386"),
    "x86_64":  ("https://deb.debian.org/debian",     "bookworm", "amd64"),
    "aarch64": ("https://deb.debian.org/debian",     "bookworm", "arm64"),
    "mips":    ("https://archive.debian.org/debian", "buster",   "mips"),
    "ppc":     ("https://archive.debian.org/debian", "jessie",   "powerpc"),
}
PACKAGES = ["busybox-static", "sash", "zsh-static", "mksh",
            "bash-static", "e2fsck-static", "cdebootstrap-static", "chkrootkit", "zutils"]
MAX_TOTAL = 100 * 1024 * 1024
MAX_MEMBER = 20 * 1024 * 1024


def get(url: str, retries: int = 6) -> bytes:
    for i in range(retries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
                return r.read()
        except Exception:
            if i == retries - 1:
                raise
            time.sleep(5 * (i + 1))
    raise RuntimeError("unreachable")


def parse_index(text: str) -> dict[str, dict]:
    out = {}
    for stanza in text.split("\n\n"):
        fields = dict(re.findall(r"^([A-Za-z0-9\-]+): (.*)$", stanza, re.M))
        if "Package" in fields and "Filename" in fields:
            out.setdefault(fields["Package"], fields)
    return out


def index(base: str, rel: str, arch: str) -> dict[str, dict]:
    url = f"{base}/dists/{rel}/main/binary-{arch}/Packages"
    try:
        return parse_index(lzma.decompress(get(url + ".xz")).decode("utf-8", "replace"))
    except Exception:
        return parse_index(gzip.decompress(get(url + ".gz")).decode("utf-8", "replace"))


def ar_members(blob: bytes):
    """Minimal reader for the `ar` container a .deb uses."""
    if blob[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    off = 8
    while off + 60 <= len(blob):
        hdr = blob[off:off + 60]
        name = hdr[:16].decode().strip().rstrip("/")
        size = int(hdr[48:58].decode().strip())
        yield name, blob[off + 60: off + 60 + size]
        off += 60 + size + (size & 1)


def is_static_elf(b: bytes) -> bool:
    """ELF executable without a PT_INTERP segment (no dynamic loader)."""
    import lief

    lief.logging.disable()
    bin_ = lief.ELF.parse(bytes(b))
    return bin_ is not None and not bin_.has_interpreter and bin_.header.file_type in (
        lief.ELF.Header.FILE_TYPE.EXEC, lief.ELF.Header.FILE_TYPE.DYN)


def static_elves(deb: bytes):
    for name, data in ar_members(deb):
        if not name.startswith("data.tar"):
            continue
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
            for m in t.getmembers():
                if not m.isreg() or m.size < 64 or m.size > MAX_MEMBER:
                    continue
                b = t.extractfile(m).read()
                if b[:4] == b"\x7fELF" and is_static_elf(b):
                    yield re.sub(r"[^A-Za-z0-9._\-]", "_", Path(m.name).name), b


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples/benign/debian")
    ap.add_argument("--downloads", default=".downloads/debian")
    args = ap.parse_args()

    # 1. Which packages every chip's release has.
    metas = {}
    for chip, (base, rel, arch) in MIRRORS.items():
        idx = index(base, rel, arch)
        metas[chip] = {pkg: idx[pkg] for pkg in PACKAGES if pkg in idx}
    keep = []
    for pkg in PACKAGES:
        missing = [f"{c} ({MIRRORS[c][1]}/{MIRRORS[c][2]})" for c in MIRRORS if pkg not in metas[c]]
        if missing:
            print(f"  skipped {pkg} on every chip: not in the index for {', '.join(missing)}")
        else:
            keep.append(pkg)
    need = sum(int(metas[c][pkg].get("Size", 0)) for c in MIRRORS for pkg in keep)
    if need > MAX_TOTAL:
        print(f"Stopping: {need / 1e6:.1f} MB of packages would exceed the {MAX_TOTAL / 1e6:.0f} MB cap.")
        return 1

    # 2. Download, verify, and list each package's static programs (nothing written yet).
    debs, progs, mismatches = {}, {}, 0
    for chip, (base, rel, arch) in MIRRORS.items():
        dl = Path(args.downloads) / f"{rel}-{arch}"
        dl.mkdir(parents=True, exist_ok=True)
        for pkg in keep:
            meta = metas[chip][pkg]
            local = dl / Path(meta["Filename"]).name
            blob = local.read_bytes() if local.exists() else get(f"{base}/{meta['Filename']}")
            if hashlib.sha256(blob).hexdigest() != meta.get("SHA256", ""):
                print(f"  SHA256 MISMATCH {chip}/{pkg}: discarded")
                mismatches += 1
                continue
            local.write_bytes(blob)
            debs[chip, pkg] = local
            progs[chip, pkg] = {name for name, _ in static_elves(blob)}
    uniform = []
    for pkg in keep:
        lacking = [c for c in MIRRORS if not progs.get((c, pkg))]
        if lacking:
            print(f"  skipped {pkg} on every chip: no verified static program for {', '.join(lacking)}")
        else:
            uniform.append(pkg)

    # 3. Write the programs of the packages every chip has.
    total = files = 0
    for chip, (base, rel, arch) in MIRRORS.items():
        out = Path(args.out) / chip
        out.mkdir(parents=True, exist_ok=True)
        got = []
        for pkg in uniform:
            blob = debs[chip, pkg].read_bytes()
            total += len(blob)
            # A package can hold several static builds under one file name (mksh
            # ships one per C library); the last one in the archive is the one kept.
            for name, b in dict(static_elves(blob)).items():
                dst = out / f"{pkg}__{name}"
                if not dst.exists():
                    dst.write_bytes(b)
                elif dst.read_bytes() != b:
                    print(f"  kept the existing {chip}/{dst.name}: it differs from the copy in "
                          f"{debs[chip, pkg].name}, so it came from an earlier index")
                files += 1
                got.append(f"{pkg}:{name}")
        print(f"{chip:8s} {rel}/{arch:8s} static programs: {', '.join(got) or 'none'}")
    print(f"\nPackages on every chip: {', '.join(uniform)}")
    print(f"Total: {total / 1e6:.1f} MB of packages, {files} static ELF files under {args.out}, "
          f"{mismatches} SHA256 mismatches")
    return 0


if __name__ == "__main__":
    sys.exit(main())
