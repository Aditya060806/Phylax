"""Pack clean programs with UPX, so the detector sees packed BENIGN files too.

    python -I scripts/pack_benign.py [--upx tools/upx/upx.exe] [--limit-per-chip N]

For every static benign program in data/manifest.csv:
  1. `upx -9` it into samples/benign/upx/<chip>/<name>__upx
  2. make a tampered copy in memory the way IoT malware does (replace the
     UPX! magic, zero the p_info sizes) and check the round trip:
     detect -> repair_upx -> `upx -d` must give back the original bytes.

Writes reports/upx_roundtrip.md. Only clean files are packed; nothing is executed
except the upx tool itself, which compresses and decompresses files.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phylax import dataset, packing  # noqa: E402

FAKE_MAGIC = b"\x0b\xad\xf0\x0d"


def run(upx: str, *args: str) -> tuple[bool, str]:
    try:
        r = subprocess.run([upx, *args], capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    msg = (r.stderr or r.stdout).strip().splitlines()
    return r.returncode == 0, (msg[-1] if msg else "")


def tamper(raw: bytes, info: packing.PackInfo, big: bool) -> bytes:
    out = bytearray(raw.replace(packing.MAGIC, FAKE_MAGIC))
    struct.pack_into((">" if big else "<") + "II", out, info.l_info + 16, 0, 0)
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upx", default=str(ROOT / "tools/upx/upx.exe"))
    ap.add_argument("--limit-per-chip", type=int, default=0)
    args = ap.parse_args()
    rows = [r for r in dataset.read_manifest(ROOT / "data/manifest.csv")
            if r.label == "benign" and r.linkage == "static"]
    per_chip: dict[str, int] = defaultdict(int)
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for r in rows:
            if args.limit_per_chip and per_chip[r.chip] >= args.limit_per_chip:
                continue
            src = ROOT / r.path
            orig = src.read_bytes()
            name = src.name
            dst = ROOT / "samples/benign/upx" / r.chip / f"{name}__upx"
            res = {"chip": r.chip, "file": name, "packed": False, "detected": "", "tampered": "",
                   "plain_roundtrip": False, "tampered_roundtrip": False, "note": ""}
            if not dst.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                ok, msg = run(args.upx, "-9", "-q", "-o", str(dst), str(src))
                if not ok:
                    res["note"] = msg
                    results.append(res)
                    continue
            per_chip[r.chip] += 1
            packed = dst.read_bytes()
            res["packed"] = True
            info = packing.detect(packed)
            res["detected"] = info.packer
            # plain round trip
            out = tmp / f"{r.sha256}.plain"
            ok, msg = run(args.upx, "-d", "-q", "-o", str(out), str(dst))
            res["plain_roundtrip"] = ok and hashlib.sha256(out.read_bytes()).hexdigest() == r.sha256
            out.unlink(missing_ok=True)
            # tampered -> detect -> repair -> unpack
            if info.l_info is not None:
                bad = tamper(packed, info, r.endian == "big")
                tinfo = packing.detect(bad)
                res["tampered"] = tinfo.packer
                fixed = packing.repair_upx(bad, tinfo)
                if fixed is not None:
                    fin, fout = tmp / f"{r.sha256}.fixed", tmp / f"{r.sha256}.fixed.out"
                    fin.write_bytes(fixed)
                    ok, msg = run(args.upx, "-d", "-q", "-o", str(fout), str(fin))
                    res["tampered_roundtrip"] = ok and hashlib.sha256(fout.read_bytes()).hexdigest() == r.sha256
                    if not ok:
                        res["note"] = f"repaired file: {msg}"
                    fout.unlink(missing_ok=True)
            results.append(res)
            print(f"{r.chip:8s} {name[:40]:40s} {res['detected']:13s} tampered->{res['tampered']:13s} "
                  f"plain {'ok' if res['plain_roundtrip'] else 'FAIL'}  repaired {'ok' if res['tampered_roundtrip'] else 'FAIL'} {res['note']}")

    lines = ["# UPX round trip on clean programs", "",
             "Each static benign program is packed with `upx -9`, then tampered the way IoT malware does "
             "(every `UPX!` magic replaced, p_info sizes zeroed). Detection, `repair_upx()` and `upx -d` must "
             "give back the original bytes (same SHA256).", "",
             "| chip | packed by upx | detected as UPX | tampered copy detected | plain unpack exact | repaired unpack exact |",
             "|---|---|---|---|---|---|"]
    by = defaultdict(list)
    for x in results:
        by[x["chip"]].append(x)
    for ch in sorted(by):
        xs = by[ch]
        p = [x for x in xs if x["packed"]]
        lines.append(f"| {ch} | {len(p)}/{len(xs)} | {sum(x['detected'] == 'upx' for x in p)} | "
                     f"{sum(x['tampered'] == 'upx-tampered' for x in p)} | {sum(x['plain_roundtrip'] for x in p)} | "
                     f"{sum(x['tampered_roundtrip'] for x in p)} |")
    notes = Counter(x["note"] for x in results if x["note"])
    if notes:
        lines += ["", "Failures:", ""] + [f"- {n} ({c}x)" for n, c in notes.most_common()]
    (ROOT / "reports/upx_roundtrip.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
