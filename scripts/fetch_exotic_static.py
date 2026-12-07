"""Fetch statically linked benign programs for the "never seen" exotic chips -
SH4, m68k and 32-bit SPARC - one set per chip.

Why: the never-seen-chips test (reports/eval.md, "Never-seen chips") trains only
on the core chips and checks whether malware for a chip with NO training data
still scores above the alarm threshold. That threshold has to be borrowed from
the core chips because the corpus has no CLEAN programs for SH4/m68k/SPARC.
These static builds of everyday tools are the clean negatives for those chips.

Sources (official Debian archives; every .deb is SHA256-verified):
  SH4  : deb.debian.org/debian-ports  unstable  sh4    (Debian ports architecture)
  m68k : deb.debian.org/debian-ports  unstable  m68k   (Debian ports architecture)
  SPARC: archive.debian.org/debian    wheezy    sparc  (last release with 32-bit sparc;
         Debian dropped sparc after wheezy. 64-bit sparc64 from debian-ports is NOT
         used: phylax.archs.detect() only accepts 32-bit big-endian SPARC.)

Pinning: the SHA256, size, source URL and .deb name of every file actually
fetched are written to scripts/exotic_static.lock on first success. Later runs
verify each download against that pin (reproducible even though "unstable"
rolls forward) and, as a second check, against the SHA256 in the live Packages
index. A mismatch is reported and the file is skipped, never written.

Archives are parsed in memory; only statically linked ELF programs (no PT_INTERP)
are written, under names we choose. Nothing is ever executed. Benign only.

  python -I scripts/fetch_exotic_static.py
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

UA = {"User-Agent": "phylax-benign-corpus-fetcher/0.1"}
# chip -> (base url, release, debian arch). Confirmed to carry static builds.
MIRRORS = {
    "sh4":   ("https://deb.debian.org/debian-ports", "unstable", "sh4"),
    "m68k":  ("https://deb.debian.org/debian-ports", "unstable", "m68k"),
    "sparc": ("https://archive.debian.org/debian",   "wheezy",   "sparc"),
}
# Statically linked benign tools, most valuable first. busybox-static carries
# the networking applets (wget, nc, telnet, ping, ifconfig, route, ...) that make
# the hardest clean negatives; the shells and klibc utilities add volume and a
# couple more network tools (klibc ships ipconfig/nfsmount). Dynamic packages
# (busybox, mksh, dash) are intentionally omitted - the ELF filter drops them.
# The second group adds smaller static programs: container inits (tini-static,
# catatonit) and the static helpers of chkrootkit, integrit and tsocks (about
# 0.5 MB each on the sh4/m68k ports, which link them with glibc), and the
# dietlibc builds of fgetty, ngetty, minit, runit and integrit on sparc wheezy
# (1-60 KB each). tini, fgetty and runit are dynamic on the ports, so the ELF
# filter drops them there. A package a chip's release lacks is skipped and
# logged; the chips need not get the same list (they are never trained on).
PACKAGES = [
    "busybox-static", "bash-static", "zsh-static", "sash",
    "klibc-utils", "e2fsck-static", "gpgv-static", "cdebootstrap-static",
    "tini", "tini-static", "catatonit", "chkrootkit", "integrit", "tsocks",
    "fgetty", "ngetty", "minit", "runit",
]
LOCK = Path("scripts/exotic_static.lock")
MAX_TOTAL = 150 * 1024 * 1024     # all chips combined
MAX_DEB = 15 * 1024 * 1024        # one package
MAX_MEMBER = 20 * 1024 * 1024     # one file inside a package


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


def _open_data_tar(name: str, data: bytes):
    """Open a .deb data.tar member. Handles gz/xz/bz2 via the stdlib and zstd if
    the optional `zstandard` package is installed; returns None if the
    compression cannot be read here (reported by the caller, never fatal)."""
    if name.endswith(".zst"):
        try:
            import zstandard
        except ImportError:
            return None
        data = zstandard.ZstdDecompressor().decompress(data, max_output_size=4 * MAX_MEMBER)
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    try:
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.ReadError:
        return None


def is_static_elf(b: bytes) -> bool:
    """ELF program without a PT_INTERP segment (no dynamic loader). A shared
    library (tsocks ships one) has no loader either, but it is not a program, so
    it is rejected by the same rule `phylax manifest add` applies."""
    import lief

    from phylax.dataset import non_program_reason

    lief.logging.disable()
    bin_ = lief.ELF.parse(bytes(b))
    return bin_ is not None and not bin_.has_interpreter and non_program_reason(bin_) is None


def static_elves(deb: bytes):
    """Yield (safe_name, bytes) for every statically linked ELF program in a .deb."""
    for name, data in ar_members(deb):
        if not name.startswith("data.tar"):
            continue
        t = _open_data_tar(name, data)
        if t is None:
            print(f"    cannot read {name} (unsupported compression); skipped")
            continue
        with t:
            for m in t.getmembers():
                if not m.isreg() or m.size < 64 or m.size > MAX_MEMBER:
                    continue
                b = t.extractfile(m).read()
                if b[:4] == b"\x7fELF" and is_static_elf(b):
                    yield re.sub(r"[^A-Za-z0-9._\-]", "_", Path(m.name).name), b


def load_lock() -> dict:
    if LOCK.exists():
        return json.loads(LOCK.read_text(encoding="utf-8"))
    return {}


def save_lock(lock: dict) -> None:
    LOCK.write_text(json.dumps(dict(sorted(lock.items())), indent=1) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples/benign/exotic")
    ap.add_argument("--downloads", default=".downloads/exotic")
    args = ap.parse_args()
    lock = load_lock()
    total = files = 0
    summary = {}
    for chip, (base, rel, arch) in MIRRORS.items():
        try:
            idx = index(base, rel, arch)
        except Exception as e:
            print(f"{chip:8s} {rel}/{arch}: index unavailable ({e}); skipped")
            summary[chip] = "index unavailable"
            continue
        out = Path(args.out) / chip
        dl = Path(args.downloads) / f"{rel}-{arch}"
        out.mkdir(parents=True, exist_ok=True)
        dl.mkdir(parents=True, exist_ok=True)
        got = []
        for pkg in PACKAGES:
            key = f"{chip}/{pkg}"
            pin = lock.get(key)
            meta = idx.get(pkg)
            if pin is None and meta is None:
                print(f"  {chip}: {pkg} not in {rel}/{arch}")
                continue
            # pin is authoritative (reproducible); fall back to the live index.
            if pin:
                url, want_sha, deb_name, size = pin["url"], pin["sha256"], pin["deb"], pin.get("size", 0)
                if meta and meta.get("SHA256", want_sha) != want_sha:
                    print(f"  note {key}: upstream index moved since the pin; honouring the pinned SHA256")
            else:
                url = f"{base}/{meta['Filename']}"
                want_sha = meta.get("SHA256", "")
                deb_name = Path(meta["Filename"]).name
                size = int(meta.get("Size", 0))
            if size and size > MAX_DEB:
                print(f"  skip {key}: {size/1e6:.1f} MB > per-package cap")
                continue
            if total + (size or 0) > MAX_TOTAL:
                print("Stopping: the total download cap would be exceeded.")
                break
            local = dl / deb_name
            try:
                blob = local.read_bytes() if local.exists() else get(url)
            except Exception as e:
                print(f"  download failed {key}: {e}")
                continue
            if hashlib.sha256(blob).hexdigest() != want_sha:
                print(f"  SHA256 MISMATCH {key}: discarded (not written, not pinned)")
                continue
            local.write_bytes(blob)
            total += len(blob)
            lock[key] = {"sha256": want_sha, "size": len(blob), "url": url,
                         "deb": deb_name, "release": rel, "arch": arch}
            n = 0
            for name, b in static_elves(blob):
                (out / f"{pkg}__{name}").write_bytes(b)
                files += 1
                n += 1
            got.append(f"{pkg}({n})")
        line = ", ".join(got) or "none"
        summary[chip] = line
        print(f"{chip:8s} {rel}/{arch:8s} static programs: {line}")
    save_lock(lock)
    print(f"\nTotal: {total / 1e6:.1f} MB downloaded, {files} static ELF files under {args.out}")
    print("Per chip:")
    for chip in MIRRORS:
        print(f"  {chip:8s} {summary.get(chip, 'none')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
