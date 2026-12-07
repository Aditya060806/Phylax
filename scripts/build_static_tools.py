"""Download small open-source programs and compile each statically for every chip.

These are benign, statically linked programs, most of them network tools:
darkhttpd, mongoose and civetweb (HTTP servers), microsocks (SOCKS5 proxy),
redir and tcptunnel (TCP port forwarders), masscan (port scanner), plus lua and
sqlite. They resemble the network behaviour of IoT malware without being
malicious: good hard negatives.

Every tool is built for the same 7 core chips, so each core chip gets the same
program list; a tool that does not build on every core chip is removed from
TOOLS. No never-seen chip is built here: zig 0.17.1 lists m68k-linux-musl as a
libc target but ships no m68k code generator ("No available targets are
compatible with triple m68k-unknown-linux..."), and has no static libc for sh4
or sparc. Those chips get prebuilt and Debian static programs instead.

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
import tempfile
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
# zig cc compiles all of a tool's source files at once, one clang per CPU core,
# and has no -j option; on a machine with little free memory that can run out.
# A tool with more sources than this is compiled one file at a time, then linked.
PARALLEL_SOURCES = 4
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
    "mongoose": {  # the library plus its stock HTTP file-server example
        "url": "https://github.com/cesanta/mongoose/archive/refs/tags/7.24.tar.gz",
        "sources": ["mongoose.c", "tutorials/http/http-server/main.c"], "include": ["."],
        "flags": ["-DMG_ENABLE_IPV6=1"],
    },
    "civetweb": {
        "url": "https://github.com/civetweb/civetweb/archive/refs/tags/v1.16.tar.gz",
        "sources": ["src/civetweb.c", "src/main.c"], "include": ["include"],
        "flags": ["-DNO_SSL", "-DLINUX", "-DUSE_STACK_SIZE=102400", "-pthread", "-lm"],
    },
    "redir": {
        "url": "https://github.com/troglobit/redir/releases/download/v3.3/redir-3.3.tar.xz",
        "sources": ["redir.c"], "flags": [],
        # redir.c includes config.h, which ./configure writes (there is no sh here
        # to run it). These are the values configure.ac's AC_INIT gives it, with
        # the default options (FTP and traffic shaping on, no v2 syntax, no libwrap).
        "config_h": '#define PACKAGE_NAME "redir"\n#define PACKAGE_VERSION "3.3"\n'
                    '#define PACKAGE_BUGREPORT "https://github.com/troglobit/redir/issues"\n',
    },
    "tcptunnel": {
        "url": "https://github.com/vakuum/tcptunnel/archive/refs/tags/v0.8.tar.gz",
        "sources": ["src/tcptunnel.c"], "flags": [],
    },
    "masscan": {
        "url": "https://github.com/robertdavidgraham/masscan/archive/refs/tags/1.3.2.tar.gz",
        "sources": "src/*.c", "flags": ["-pthread", "-lm"],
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
    else:  # .tar.gz, .tar.xz, .tar.bz2
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
            t.extractall(dst, filter="data")  # refuses absolute paths, links outside, devices
    marker.write_text(sha)
    print(f"fetched {name} ({len(blob) / 1e6:.2f} MB, sha256 {sha[:16]}...)")
    return next(p for p in dst.iterdir() if p.is_dir())


def sources(src: Path, spec: dict) -> list[str]:
    if isinstance(spec["sources"], str):
        files = sorted(src.glob(spec["sources"]))
        return [str(f) for f in files if f.name not in spec.get("exclude", [])]
    return [str(src / f) for f in spec["sources"]]


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")


def compile_tool(src: Path, spec: dict, target: str, dst: Path) -> subprocess.CompletedProcess:
    """Build one tool for one target; the compiler flags are the same either way."""
    zig = [PY, "-m", "ziglang", "cc", "-target", target, "-O2"]
    includes = [f"-I{src / d}" for d in spec.get("include", [])]
    files = sources(src, spec)
    if len(files) <= PARALLEL_SOURCES:
        return run([*zig, "-static", "-s", "-w", "-o", str(dst), *includes, *files, *spec["flags"]])
    cflags = [f for f in spec["flags"] if not f.startswith("-l")]
    with tempfile.TemporaryDirectory() as tmp:
        objs = []
        for i, f in enumerate(files):
            obj = str(Path(tmp) / f"{i:03d}_{Path(f).stem}.o")
            r = run([*zig, "-w", "-c", "-o", obj, *includes, f, *cflags])
            if r.returncode != 0:
                return r
            objs.append(obj)
        return run([*zig, "-static", "-s", "-w", "-o", str(dst), *objs, *spec["flags"]])


def main() -> int:
    lock = json.loads(LOCK.read_text()) if LOCK.exists() else {}
    out_root = ROOT / "samples" / "benign" / "selfbuilt"
    ok = fail = 0
    for name, spec in TOOLS.items():
        src = fetch(name, spec, lock)
        LOCK.write_text(json.dumps(lock, indent=2))
        if "config_h" in spec:
            (src / "config.h").write_text(spec["config_h"])
        built = 0
        for chip, target in TARGETS.items():
            out = out_root / chip
            out.mkdir(parents=True, exist_ok=True)
            dst = out / f"{name}__{name}"
            if dst.exists():
                ok += 1
                built += 1
                continue
            r = compile_tool(src, spec, target, dst)
            if r.returncode == 0:
                ok += 1
                built += 1
                continue
            fail += 1
            lines = r.stderr.strip().splitlines()
            err = next((ln for ln in lines if "error" in ln.lower()), lines[-1] if lines else
                       f"no message, exit code {r.returncode:#x}")
            print(f"  FAILED {name} for {chip}: {err}")
        print(f"{name}: built for {built} of {len(TARGETS)} chips")
    print(f"\n{ok} built, {fail} failed, under {out_root}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
