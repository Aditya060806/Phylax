"""Download 4 small open-source programs and compile each statically for every chip.

These are benign, statically linked programs, including two network servers
(darkhttpd: HTTP server, microsocks: SOCKS5 proxy) that resemble the network
behaviour of IoT malware without being malicious: good hard negatives.

Sources are downloaded once into .downloads/src/<name>/ (each in its own folder).
GitHub release tarballs have no published checksum, so their SHA256 is pinned
in scripts/static_tools.lock on first download and checked on every later run.
The programs are compiled with zig cc and never run.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
UA = {"User-Agent": "phylax-benign-corpus-fetcher/0.1"}
LOCK = ROOT / "scripts" / "static_tools.lock"
TARGETS = {
    "arm": "arm-linux-musleabi", "mips": "mips-linux-musleabi", "mipsel": "mipsel-linux-musleabi",
    "ppc": "powerpc-linux-musleabi", "x86": "x86-linux-musl", "x86_64": "x86_64-linux-musl",
    "aarch64": "aarch64-linux-musl",
}
TOOLS = {
    "darkhttpd": {
        "url": "https://github.com/emikulic/darkhttpd/archive/refs/tags/v1.16.tar.gz",
        "sources": ["darkhttpd.c"], "flags": [],
    },
    "microsocks": {
        "url": "https://github.com/rofl0r/microsocks/archive/refs/tags/v1.0.4.tar.gz",
        "sources": ["sockssrv.c", "server.c", "sblist.c", "sblist_delete.c"], "flags": ["-pthread"],
    },
    "lua": {
        "url": "https://www.lua.org/ftp/lua-5.4.7.tar.gz",
        "sources": "src/*.c", "exclude": ["luac.c"], "flags": ["-DLUA_USE_POSIX", "-lm"],
    },
    "sqlite": {
        "url": "https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip",
        "sources": ["shell.c", "sqlite3.c"],
        "flags": ["-DSQLITE_THREADSAFE=0", "-DSQLITE_OMIT_LOAD_EXTENSION", "-lm"],
    },
}


def fetch(name: str, spec: dict, lock: dict) -> Path:
    dst = ROOT / ".downloads" / "src" / name
    marker = dst / ".fetched"
    if marker.exists():
        return next(p for p in dst.iterdir() if p.is_dir())
    with urllib.request.urlopen(urllib.request.Request(spec["url"], headers=UA), timeout=120) as r:
        blob = r.read()
    sha = hashlib.sha256(blob).hexdigest()
    if name in lock and lock[name] != sha:
        raise SystemExit(f"{name}: SHA256 changed since it was pinned ({lock[name]} -> {sha}); refusing")
    lock[name] = sha
    dst.mkdir(parents=True, exist_ok=True)
    if spec["url"].endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for m in z.infolist():
                p = (dst / m.filename).resolve()
                if dst.resolve() in p.parents and not m.is_dir():
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(z.read(m))
    else:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
            t.extractall(dst, filter="data")  # refuses absolute paths, links outside, devices
    marker.write_text(sha)
    print(f"fetched {name} ({len(blob) / 1e6:.2f} MB, sha256 {sha[:16]}...)")
    return next(p for p in dst.iterdir() if p.is_dir())


def sources(src: Path, spec: dict) -> list[str]:
    if isinstance(spec["sources"], str):
        files = sorted(src.glob(spec["sources"]))
        return [str(f) for f in files if f.name not in spec.get("exclude", [])]
    return [str(src / f) for f in spec["sources"]]


def main() -> int:
    lock = json.loads(LOCK.read_text()) if LOCK.exists() else {}
    out_root = ROOT / "samples" / "benign" / "selfbuilt"
    ok = fail = 0
    for name, spec in TOOLS.items():
        src = fetch(name, spec, lock)
        LOCK.write_text(json.dumps(lock, indent=2))
        for chip, target in TARGETS.items():
            out = out_root / chip
            out.mkdir(parents=True, exist_ok=True)
            dst = out / f"{name}__{name}"
            if dst.exists():
                ok += 1
                continue
            cmd = [PY, "-m", "ziglang", "cc", "-target", target, "-O2", "-static", "-s", "-w",
                   "-o", str(dst), *sources(src, spec), *spec["flags"]]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode == 0:
                ok += 1
            else:
                fail += 1
                print(f"  FAILED {name} for {chip}: {r.stderr.strip().splitlines()[-1] if r.stderr.strip() else '?'}")
        print(f"{name}: built for {len(TARGETS)} chips")
    print(f"\n{ok} built, {fail} failed, under {out_root}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
