"""Unpack-then-scan one ELF: if it is UPX-packed, statically decompress it
(repair_upx + `upx -d`) inside the project scratch dir, then scan the unpacked
bytes with the shared phylax.scan builder. Otherwise scan the input directly.

    python -I scripts/scan_unpacked.py FILE [--upx PATH]

Decompression lives here in scripts/, so the phylax package stays process-free:
`upx -d` only decompresses, and the sample itself never runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from phylax import packing, scan  # noqa: E402
from phylax.ingest import ingest  # noqa: E402
from phylax.lift import lift_sample  # noqa: E402
from scratch import project_scratch  # noqa: E402


def find_upx(given: str | None) -> str:
    cand = given or shutil.which("upx") or str(ROOT / "tools" / "upx" / "upx.exe")
    if not Path(cand).exists():
        sys.exit("upx not found: pass --upx PATH or put upx.exe in tools/upx/ (https://github.com/upx/upx/releases)")
    return cand


def _scan_file(path: Path) -> dict:
    s = ingest(path)
    r = lift_sample(s)
    return scan.scan_sample(s, r)


def scan_path(path, upx: str | None = None) -> dict:
    path = Path(path)
    raw = path.read_bytes()
    info = packing.detect(raw)
    if info.packer not in ("upx", "upx-tampered"):
        return _scan_file(path)

    upx = find_upx(upx)
    fixed = packing.repair_upx(raw, info) or raw
    with project_scratch() as tmp:
        src, dst = tmp / "in", tmp / "out.locked"
        src.write_bytes(fixed)
        r = subprocess.run([upx, "-d", "-q", "-o", str(dst), str(src)],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0 or not dst.exists():
            note = " ".join((r.stderr or r.stdout).strip().splitlines()[-1:])
            sys.exit(f"upx -d failed: {note or r.returncode}")
        os.chmod(dst, stat.S_IREAD)
        if packing.detect(dst.read_bytes()).packed:
            sys.exit("output still looks packed after upx -d")
        out = _scan_file(dst)
    out["outer_packer"] = info.packer
    out["packed_sha256"] = hashlib.sha256(raw).hexdigest()
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("file")
    ap.add_argument("--upx")
    args = ap.parse_args()
    print(json.dumps(scan_path(args.file, args.upx), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
