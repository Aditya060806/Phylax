"""Reviewer probe (read-only for the repo's data): exercise the import's untested guard paths on
benign and synthetic files inside ROOT/.scratch. Never touches data/manifest.csv or the real
samples; never runs a sample. Prints what each guard does.
"""
from __future__ import annotations

import csv
import hashlib
import os
import stat
import sys
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import pyzipper  # noqa: E402

import import_bazaar  # noqa: E402
from fetch_bazaar import PROV_FIELDS  # noqa: E402
from phylax import dataset  # noqa: E402
from scratch import project_scratch  # noqa: E402

BIN = ROOT / "samples" / "benign_bin"
APPROVAL = "probe approval: benign and synthetic files only"


def zip_one(zp: Path, members: list[tuple[str, bytes]], pwd: bytes = b"infected") -> None:
    zp.parent.mkdir(parents=True, exist_ok=True)
    with pyzipper.AESZipFile(zp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(pwd)
        for name, data in members:
            z.writestr(name, data)


def provenance(zdir: Path, rows: list[dict]) -> None:
    zdir.mkdir(parents=True, exist_ok=True)
    with (zdir / "provenance.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=PROV_FIELDS)
        w.writeheader()
        w.writerows(rows)


def prow(sha: str, fam: str, zp: Path, approval: str = APPROVAL, downloaded: str = "2026-12-06T10:00:00+00:00") -> dict:
    return {"sha256": sha, "chip_hint": "", "family": fam, "signature": fam.capitalize(),
            "first_seen": "2025-01-01 00:00:00", "file_name": sha, "file_size": 0, "tlsh": "",
            "role": "train+test", "source": "malwarebazaar", "approval_ref": approval,
            "downloaded_at": downloaded, "zip_path": str(zp), "status": "ok"}


def run(argv: list[str]) -> str:
    try:
        rc = import_bazaar.main(argv)
        return f"returned {rc}"
    except SystemExit as e:
        return f"SystemExit({str(e.code)[:110]!r})"


def main() -> int:
    arm = (BIN / "syscall_probe-arm.elf").read_bytes()
    x64 = (BIN / "syscall_probe-x86_64.elf").read_bytes()
    sa, sx = hashlib.sha256(arm).hexdigest(), hashlib.sha256(x64).hexdigest()
    with project_scratch("review-probe-") as tmp:
        def args(case: str) -> list[str]:
            return ["--zips", str(tmp / case / "zips"), "--out", str(tmp / case / "out"),
                    "--manifest", str(tmp / case / "manifest.csv"), "--upx", str(tmp / "no-upx.exe")]

        # A: provenance row without approval_ref
        z = tmp / "A" / "zips"
        zip_one(z / "mirai" / f"{sa}.zip", [(sa, arm)])
        provenance(z, [prow(sa, "mirai", z / "mirai" / f"{sa}.zip", approval="")])
        print("A empty approval_ref:", run(args("A")), "| out exists:", (tmp / "A" / "out").exists(),
              "| manifest exists:", (tmp / "A" / "manifest.csv").exists())

        # B: a sample whose sha is already a benign row
        z = tmp / "B" / "zips"
        zip_one(z / "mirai" / f"{sa}.zip", [(sa, arm)])
        provenance(z, [prow(sa, "mirai", z / "mirai" / f"{sa}.zip")])
        benign = dataset.Row(sha256=sa, path="samples/benign_bin/syscall_probe-arm.elf", chip="arm", label="benign",
                             source="zig-musl", package="syscall_probe", linkage="static", stripped=False, size=len(arm),
                             packed="none", endian="little")
        dataset.write_manifest(tmp / "B" / "manifest.csv", [benign])
        before = (tmp / "B" / "manifest.csv").read_bytes()
        print("B sha collision with benign:", run(args("B")), "| out exists:", (tmp / "B" / "out").exists(),
              "| manifest unchanged:", (tmp / "B" / "manifest.csv").read_bytes() == before)

        # C-F: deterministic content problems become exclusions with a reason
        z = tmp / "C" / "zips"
        text = b"just some text, not an executable file at all " * 4
        st = hashlib.sha256(text).hexdigest()
        fake = hashlib.sha256(b"something else").hexdigest()
        two = hashlib.sha256(b"two-members").hexdigest()
        badpw = hashlib.sha256(b"bad-password").hexdigest()
        zip_one(z / "mirai" / f"{sx}.zip", [(sx, x64)])            # fine
        zip_one(z / "gafgyt" / f"{fake}.zip", [(fake, arm)])        # hash mismatch
        zip_one(z / "mozi" / f"{st}.zip", [(st, text)])              # not an ELF
        zip_one(z / "tsunami" / f"{two}.zip", [("a", arm), ("b", x64)])  # 2 members
        zip_one(z / "tsunami" / f"{badpw}.zip", [(badpw, arm)], pwd=b"wrong")  # wrong password
        provenance(z, [prow(sx, "mirai", z / "mirai" / f"{sx}.zip"),
                       prow(fake, "gafgyt", z / "gafgyt" / f"{fake}.zip"),
                       prow(st, "mozi", z / "mozi" / f"{st}.zip"),
                       prow(two, "tsunami", z / "tsunami" / f"{two}.zip"),
                       prow(badpw, "tsunami", z / "tsunami" / f"{badpw}.zip")])
        print("C content problems:", run(args("C")))
        with (tmp / "C" / "out" / "import_log.csv").open(newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                print(f"    {r['sha256'][:12]} {r['mb_family']:8s} {r['status']:9s} {r['reason']}")
        rows = dataset.read_manifest(tmp / "C" / "manifest.csv")
        print("    manifest rows:", [(r.family, r.chip, r.approval_ref == APPROVAL, r.collected) for r in rows])

        # G: an expected locked file with different bytes stops the run
        locked = sorted((tmp / "C" / "out").rglob("*.bin.locked"))
        p = locked[0]
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        data = bytearray(p.read_bytes())
        data[-1] ^= 0xFF
        p.write_bytes(bytes(data))
        os.chmod(p, stat.S_IREAD)
        before = (tmp / "C" / "manifest.csv").read_bytes()
        print("G changed locked file:", run(args("C")), "| manifest unchanged:",
              (tmp / "C" / "manifest.csv").read_bytes() == before)
    return 0


if __name__ == "__main__":
    sys.exit(main())
