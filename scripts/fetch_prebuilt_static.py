"""Fetch prebuilt, statically linked multicall programs: toybox and busybox.

Why: these are static builds against small C libraries (musl, uClibc) of
everyday tools with many network applets (wget, nc, ping, ifconfig, ...), so
they are hard clean negatives. They come from neither Debian nor our own
compiler, and they cover the never-seen chips (SH4, m68k, SPARC) as well.

Sources (the projects' own download pages, over HTTPS):
  toybox 0.8.15   landley.net/toybox/downloads/binaries/0.8.15/toybox-<arch>
                  the 7 core chips, sh4 and m68k (there is no sparc build)
  busybox 1.21.1  busybox.net/downloads/binaries/1.21.1/busybox-<arch>
                  sh4, m68k and sparc only: there is no aarch64 build, so it
                  cannot give every core chip the same program list (the core
                  chips have Debian's busybox-static instead)

Neither project publishes checksums for these files, so the SHA256 of each one
is pinned in scripts/prebuilt_static.lock on first download and every later run
checks against the pin; a file that does not match is reported and not written.
A file is written and pinned only after phylax.ingest parses it as a static ELF
program for the expected chip. Nothing is ever executed. Benign only.

  python -I scripts/fetch_prebuilt_static.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

from phylax.archs import detect
from phylax.dataset import non_program_reason
from phylax.ingest import parse_elf

ROOT = Path(__file__).resolve().parents[1]
UA = {"User-Agent": "phylax-benign-corpus-fetcher/0.1"}
LOCK = ROOT / "scripts" / "prebuilt_static.lock"
TOYBOX = "https://landley.net/toybox/downloads/binaries/0.8.15/toybox-"
BUSYBOX = "https://busybox.net/downloads/binaries/1.21.1/busybox-"
# (program, chip as phylax.archs.detect names it, download url)
FILES = [
    *(("toybox", chip, TOYBOX + arch) for chip, arch in [
        ("arm", "armv7l"), ("mips", "mips"), ("mipsel", "mipsel"), ("ppc", "powerpc"),
        ("x86", "i686"), ("x86_64", "x86_64"), ("aarch64", "aarch64"),
        ("sh4", "sh4"), ("m68k", "m68k")]),
    *(("busybox", chip, BUSYBOX + arch) for chip, arch in [
        ("sh4", "sh4"), ("m68k", "m68k"), ("sparc", "sparc")]),
]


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


def problem(raw: bytes, chip: str) -> str | None:
    """Why these bytes are not a static ELF program for `chip`; None when they are one."""
    if raw[:4] != b"\x7fELF":
        return "not an ELF file"
    binary = parse_elf(raw)
    if binary is None:
        return "not a parseable ELF file"
    try:
        found = detect(binary).name
    except ValueError as e:
        return str(e)
    if found != chip:
        return f"an ELF file for {found}, not {chip}"
    if binary.has_interpreter:
        return "dynamically linked"
    return non_program_reason(binary)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "samples" / "benign" / "prebuilt"))
    args = ap.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}
    done, problems = [], []
    for prog, chip, url in FILES:
        key = f"{chip}/{prog}"
        dst = Path(args.out) / chip / f"{prog}__{prog}"
        pin = lock.get(key)
        if pin and pin["url"] != url:
            problems.append(f"{key}: pinned for {pin['url']}, not {url}; not written")
            continue
        have = dst.read_bytes() if dst.exists() else None
        if pin and have is not None and hashlib.sha256(have).hexdigest() == pin["sha256"]:
            done.append(f"{key:14s} {len(have):>9,d} bytes  sha256 {pin['sha256'][:16]}...  matches the pin")
            continue
        try:
            raw = get(url)
        except Exception as e:
            problems.append(f"{key}: download failed ({e})")
            continue
        sha = hashlib.sha256(raw).hexdigest()
        if pin and sha != pin["sha256"]:
            problems.append(f"{key}: SHA256 MISMATCH (pinned {pin['sha256'][:16]}..., got {sha[:16]}...); not written")
            continue
        why = problem(raw, chip)
        if why:
            problems.append(f"{key}: {why}; not written")
            continue
        if have is not None and have != raw:
            problems.append(f"{key}: {dst} already exists with other bytes; left unchanged")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
        state = "matches the pin" if pin else "pinned now"
        lock[key] = {"sha256": sha, "size": len(raw), "url": url}
        done.append(f"{key:14s} {len(raw):>9,d} bytes  sha256 {sha[:16]}...  {state}")
    LOCK.write_text(json.dumps(dict(sorted(lock.items())), indent=1) + "\n", encoding="utf-8")
    for line in done:
        print(f"  {line}")
    for line in problems:
        print(f"  PROBLEM {line}")
    print(f"\n{len(done)} of {len(FILES)} static programs under {args.out}, {len(problems)} problems")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
