"""Statically unpack UPX-packed ELF files: repair tampered headers, then `upx -d`.

    python -I scripts/unpack_upx.py IN_DIR OUT_DIR [--upx PATH]

`upx -d` only decompresses the file it is given; the sample itself never runs.
This lives outside the `phylax` package on purpose: the package must never
start a process (a test enforces it). Each unpacked file is written read-only
as <name>__unpacked next to a CSV log (unpack_log.csv) that links the packed
and unpacked SHA256, so both stay traceable in the manifest.

Packed and unpacked copies are both kept: results are reported on each.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from phylax import packing  # noqa: E402
from scratch import project_scratch  # noqa: E402


def find_upx(given: str | None) -> str:
    cand = given or shutil.which("upx") or str(ROOT / "tools" / "upx" / "upx.exe")
    if not Path(cand).exists():
        sys.exit("upx not found: pass --upx PATH or put upx.exe in tools/upx/ (https://github.com/upx/upx/releases)")
    return cand


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("indir")
    ap.add_argument("outdir")
    ap.add_argument("--upx")
    args = ap.parse_args()
    upx = find_upx(args.upx)
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    log = []
    with project_scratch() as tmp:
        for p in sorted(Path(args.indir).rglob("*")):
            if not p.is_file():
                continue
            raw = p.read_bytes()
            info = packing.detect(raw)
            if info.packer not in ("upx", "upx-tampered"):
                continue
            sha = hashlib.sha256(raw).hexdigest()
            fixed = packing.repair_upx(raw, info) or raw
            src, dst = Path(tmp) / f"{sha}.in", Path(tmp) / f"{sha}.out"
            src.write_bytes(fixed)
            try:
                r = subprocess.run([upx, "-d", "-q", "-o", str(dst), str(src)],
                                   capture_output=True, text=True, timeout=120)
                ok = r.returncode == 0 and dst.exists()
                note = "" if ok else " ".join((r.stderr or r.stdout).strip().splitlines()[-1:])
            except subprocess.TimeoutExpired:
                ok, note = False, "timeout"
            row = {"packed_sha256": sha, "file": p.name, "packer": info.packer,
                   "repaired": fixed != raw, "unpacked_sha256": "", "status": "ok" if ok else f"failed: {note}"}
            if ok:
                data = dst.read_bytes()
                if packing.detect(data).packed:
                    row["status"] = "failed: output still looks packed"
                else:
                    row["unpacked_sha256"] = hashlib.sha256(data).hexdigest()
                    target = out / f"{p.name}__unpacked"
                    if not target.exists():
                        target.write_bytes(data)
                        os.chmod(target, stat.S_IREAD)
            log.append(row)
            print(f"{p.name}: {info.packer}{' (repaired)' if row['repaired'] else ''} -> {row['status']}")
    if log:
        with (out / "unpack_log.csv").open("a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(log[0]))
            if f.tell() == 0:
                w.writeheader()
            w.writerows(log)
    ok = sum(r["status"] == "ok" for r in log)
    print(f"{len(log)} UPX files, {ok} unpacked, {len(log) - ok} failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
