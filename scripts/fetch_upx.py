"""Fetch the official UPX releases whose version the packed malware carries.

    python -I scripts/fetch_upx.py

Packed malware in data/manifest.csv names its UPX version in the string
"$Id: UPX <v> Copyright ...": 3.91, 3.94, 3.95, 3.96, 4.22, 4.24 and 5.02.
UPX prints a 4-character version there, so release 4.2.2 prints 4.22,
4.2.4 prints 4.24 and 5.0.2 prints 5.02. scripts/pack_benign.py packs clean
programs with the same releases, so the version a packed file carries says
nothing about its label. 5.3.1 (prints 5.31) is kept as well: the week-4
clean copies were packed with it (scripts/retire_upx531.py retires them).

Each release's Windows build comes from github.com/upx/upx/releases over
HTTPS into tools/upx/<version>/upx.exe, <version> being the string UPX prints
in "$Id". GitHub publishes a SHA256 digest only for 5.3.1 and 5.0.2; every
download is checked against that digest or, for the others, against the pin
in scripts/upx_tools.lock written on first download. The lock pins both the
zip and the upx.exe inside it. Downloads are cached in .downloads/upx/.

The only program started is each fetched upx.exe with --version, to check it
reports the release it was fetched as.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "scripts" / "upx_tools.lock"
CACHE = ROOT / ".downloads" / "upx"
TOOLS = ROOT / "tools" / "upx"
BASE = "https://github.com/upx/upx/releases/download/"
UA = {"User-Agent": "phylax-upx-fetcher/0.1"}
# "$Id" version -> (release, Windows asset, SHA256 GitHub publishes for the asset)
RELEASES = {
    "3.91": ("3.91", "upx391w.zip", None),
    "3.94": ("3.94", "upx394w.zip", None),
    "3.95": ("3.95", "upx-3.95-win64.zip", None),
    "3.96": ("3.96", "upx-3.96-win64.zip", None),
    "4.22": ("4.2.2", "upx-4.2.2-win64.zip", None),
    "4.24": ("4.2.4", "upx-4.2.4-win64.zip", None),
    "5.02": ("5.0.2", "upx-5.0.2-win64.zip", "1cff6d6ee01c404d4a1ae56003056bd4cfa28d0a5cea1d0950daaf872a4facc9"),
    "5.31": ("5.3.1", "upx-5.3.1-win64.zip", "9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04"),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def upx_exe(version: str) -> Path:
    """Where scripts expect the UPX release that prints `version` in "$Id"."""
    return TOOLS / version / "upx.exe"


def reported_version(exe: Path) -> str:
    r = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=60)
    return (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr).strip() else ""


def fetch_one(version: str, pin: dict | None) -> tuple[dict | None, str]:
    """(lock entry, status) for one release; entry None on failure."""
    release, asset, published = RELEASES[version]
    url = f"{BASE}v{release}/{asset}"
    expected_zip = published or (pin or {}).get("zip_sha256")
    if pin and pin.get("url") != url:
        return None, f"pinned for {pin.get('url')}, not {url}"
    exe = upx_exe(version)
    if pin and exe.exists() and sha256(exe.read_bytes()) == pin["exe_sha256"]:
        return pin, "present, matches the pin"
    cached = CACHE / asset
    blob = cached.read_bytes() if cached.exists() else None
    if blob is None or (expected_zip and sha256(blob) != expected_zip):
        blob = get(url)
    zsha = sha256(blob)
    if expected_zip and zsha != expected_zip:
        return None, f"zip SHA256 MISMATCH (expected {expected_zip[:16]}..., got {zsha[:16]}...)"
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        members = [n for n in z.namelist() if n.lower().rsplit("/", 1)[-1] == "upx.exe"]
        if len(members) != 1:
            return None, f"expected one upx.exe in {asset}, found {members}"
        data = z.read(members[0])
    esha = sha256(data)
    if pin and esha != pin["exe_sha256"]:
        return None, f"upx.exe SHA256 MISMATCH (pinned {pin['exe_sha256'][:16]}..., got {esha[:16]}...)"
    CACHE.mkdir(parents=True, exist_ok=True)
    if not cached.exists() or cached.read_bytes() != blob:
        cached.write_bytes(blob)
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_bytes(data)
    entry = {"release": f"v{release}", "url": url, "zip_sha256": zsha, "zip_size": len(blob),
             "member": members[0], "exe_sha256": esha, "exe_size": len(data)}
    if pin and pin != entry:
        return None, "download matches the pinned hashes but not the rest of the pin"
    state = "matches the pin" if pin else ("matches GitHub's digest, pinned now" if published else "pinned now")
    return entry, f"written, {state}"


def main() -> int:
    lock = json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}
    problems = []
    for version in RELEASES:
        release = RELEASES[version][0]
        try:
            entry, status = fetch_one(version, lock.get(version))
        except Exception as e:
            entry, status = None, f"download failed ({e})"
        if entry is None:
            problems.append(f"{version}: {status}")
            print(f"  PROBLEM {version:5s} {status}")
            continue
        lock[version] = entry
        line = reported_version(upx_exe(version))
        if release not in line.split():
            problems.append(f"{version}: upx.exe --version printed {line!r}, expected release {release}")
        print(f"  {version:5s} v{release:6s} {entry['exe_size']:>9,d} bytes  exe sha256 {entry['exe_sha256'][:16]}...  "
              f"{status}; --version: {line}")
    LOCK.write_text(json.dumps(dict(sorted(lock.items())), indent=1) + "\n", encoding="utf-8")
    ok = len(RELEASES) - len(problems)
    print(f"\n{ok} of {len(RELEASES)} UPX releases under {TOOLS.relative_to(ROOT)}, {len(problems)} problems")
    for p in problems:
        print(f"  PROBLEM {p}")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
