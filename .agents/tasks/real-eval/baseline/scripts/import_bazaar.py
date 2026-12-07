"""Import downloaded MalwareBazaar ZIPs into the PHYLAX corpus, in one step.

    python -I scripts/import_bazaar.py [--zips samples/malicious/bazaar] [--upx tools/upx/upx.exe]

For every ZIP that scripts/fetch_bazaar.py logged as downloaded:
  1. read the ELF straight out of the AES-encrypted ZIP (password "infected") in
     memory, with pyzipper; the stdlib zipfile cannot decrypt AES
  2. take the chip from the ELF header (MalwareBazaar's label is only a hint)
  3. unpack each UPX-packed sample once (`upx -d`, decompression only) and group
     near-copies on the UNPACKED content: a TLSH digest we compute over the
     unpacked bytes (not MalwareBazaar's packed-file digest), clustered at
     distance <= 50 within a family, becomes the manifest's `package`, so every
     train/test split keeps variants of one bot on the same side and the grouping
     reflects program content rather than the UPX stub
  4. write it read-only as samples/malicious/bazaar_elf/<chip>/<group>__<sha256>.bin.locked
  5. UPX-packed samples keep their unpacked twin in the same group, so packed and
     unpacked are both tested
  6. label QA: verify each sample's static family markers against MalwareBazaar's
     tag and write the evidence to label_qa.csv; disagreements are FLAGGED, never
     dropped (the corpus is user-gated and PS-3 wants attribution with evidence)
  7. add every file to data/manifest.csv: label malicious, family, first_seen,
     packed state, approval_ref (from the download log)

Nothing is executed: samples are only read as bytes. `upx -d` is the only
program started, and it only decompresses. Lives outside the phylax package,
which never starts a process.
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
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

# MalwareBazaar serves AES-encrypted ZIPs (compression method 99), which the
# standard library's zipfile cannot decrypt. pyzipper reads AES and legacy ZipCrypto.
try:
    import pyzipper  # noqa: E402
except ImportError:
    sys.exit("pyzipper is required to read MalwareBazaar's AES-encrypted ZIPs: "
             r".\.venv\Scripts\python.exe -m pip install pyzipper")

import lief  # noqa: E402

from phylax import dataset, family_sig, neardup, packing  # noqa: E402
from phylax.archs import detect  # noqa: E402
from scratch import project_scratch  # noqa: E402

lief.logging.disable()
PASSWORD = b"infected"
GROUP_DISTANCE = 50  # looser than selection (30): grouping errs towards keeping relatives together
MANIFEST = ROOT / "data" / "manifest.csv"


def lock_write(path: Path, data: bytes) -> None:
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, stat.S_IREAD)


def unpack(upx: str | None, data: bytes) -> bytes | None:
    if not upx:
        return None
    info = packing.detect(data)
    if info.packer not in ("upx", "upx-tampered"):
        return None
    fixed = packing.repair_upx(data, info) or data
    with project_scratch() as tmp:
        src, dst = Path(tmp) / "in", Path(tmp) / "out"
        src.write_bytes(fixed)
        try:
            r = subprocess.run([upx, "-d", "-q", "-o", str(dst), str(src)], capture_output=True, timeout=120)
        except subprocess.TimeoutExpired:
            return None
        if r.returncode != 0 or not dst.exists():
            return None
        out = dst.read_bytes()
    return None if packing.detect(out).packed else out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--zips", default="samples/malicious/bazaar")
    ap.add_argument("--out", default="samples/malicious/bazaar_elf")
    ap.add_argument("--upx", default=str(ROOT / "tools/upx/upx.exe"))
    args = ap.parse_args()
    zdir, odir = ROOT / args.zips, ROOT / args.out
    prov = zdir / "provenance.csv"
    if not prov.exists():
        sys.exit(f"{prov.relative_to(ROOT)} not found: download first with scripts/fetch_bazaar.py")
    upx = args.upx if Path(args.upx).exists() else shutil.which("upx")
    if not upx:
        print("upx not found: packed samples are imported packed only (no unpacked twin)")

    meta = {}
    with prov.open(newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["status"] == "ok":
                meta[r["sha256"]] = r

    # 1-2: read every sample in memory, chip from the ELF header
    samples, problems = [], Counter()
    for sha, m in sorted(meta.items()):
        zp = ROOT / m["zip_path"]
        try:
            with pyzipper.AESZipFile(zp) as z:
                members = [i for i in z.infolist() if not i.is_dir()]
                if len(members) != 1:
                    problems[f"zip has {len(members)} files (expected 1)"] += 1
                    continue
                data = z.read(members[0], pwd=PASSWORD)
        except FileNotFoundError:
            problems["zip missing (antivirus?)"] += 1
            continue
        except Exception as e:
            problems[f"unreadable zip: {type(e).__name__}"] += 1
            continue
        if data[:4] != b"\x7fELF":
            problems["not an ELF"] += 1
            continue
        if hashlib.sha256(data).hexdigest() != sha:
            problems["hash mismatch"] += 1
            continue
        b = lief.ELF.parse(list(data))
        try:
            chip = detect(b).name if b is not None else None
        except Exception:
            chip = None
        if chip is None:
            problems["unsupported chip"] += 1
            continue
        samples.append({"sha": sha, "data": data, "chip": chip, **m})

    # 3: unpack each packed sample once (reused for grouping and the twin), then
    #    group near-copies on CONTENT. Digest the unpacked bytes when we have them,
    #    else the raw bytes; fall back to MalwareBazaar's TLSH only if digest()
    #    declines (too small/uniform). Grouping on content, not the UPX stub, keeps
    #    a packed build and its unpacked variant in the same group.
    for s in samples:
        s["unpacked"] = unpack(upx, s["data"])
        content = s["unpacked"] if s["unpacked"] is not None else s["data"]
        s["digest"] = neardup.digest(content) or s.get("tlsh") or ""
    by_fam = defaultdict(list)
    for s in samples:
        by_fam[s["family"]].append(s)
    for fam, ss in by_fam.items():
        for s, c in zip(ss, neardup.cluster([s["digest"] for s in ss], GROUP_DISTANCE)):
            s["group"] = f"mb-{fam}-g{c:03d}"

    # 4-5: locked files, plus the already-unpacked twins
    extra = {}  # output sha -> sample dict (family, first_seen, approval_ref, group)
    n_unpacked = 0
    for s in samples:
        name = f"{s['group']}__{s['sha']}"
        lock_write(odir / s["chip"] / f"{name}.bin.locked", s["data"])
        extra[s["sha"]] = s
        u = s["unpacked"]
        if u is not None:
            usha = hashlib.sha256(u).hexdigest()
            lock_write(odir / s["chip"] / f"{name}__unpacked.bin.locked", u)
            extra[usha] = s
            n_unpacked += 1

    # 6: label QA / attribution evidence. Verify each sample's UNPACKED bytes (the
    #    UPX stub hides markers, and Mozi tampers the header) against MalwareBazaar's
    #    tag, write the evidence, and FLAG disagreements - do NOT drop them, and do
    #    NOT feed this to the model. (family_sig is read-only, bytes-only.)
    qa_counts = Counter()
    qa_path = odir / "label_qa.csv"
    qa_path.parent.mkdir(parents=True, exist_ok=True)
    with qa_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["sha256", "mb_family", "verified_family", "evidence", "agreement"])
        w.writeheader()
        for s in samples:
            content = s["unpacked"] if s["unpacked"] is not None else s["data"]
            v = family_sig.verify(content)
            agreement = "unclear" if v.is_unclear else ("ok" if v.agrees_with(s["family"]) else "mismatch")
            qa_counts[agreement] += 1
            w.writerow({"sha256": s["sha"], "mb_family": s["family"], "verified_family": v.family,
                        "evidence": ";".join(v.evidence), "agreement": agreement})

    # 7: manifest rows
    rows, skipped = dataset.scan_dir(odir, "malicious", "malwarebazaar", root=ROOT,
                                     approval_ref="(per file, from provenance.csv)")
    for r in rows:
        s = extra.get(r.sha256)
        if s is None:
            continue
        r.family = s["family"]
        r.first_seen = (s.get("first_seen") or "")[:10]
        r.approval_ref = s.get("approval_ref") or r.approval_ref
        r.package = s["group"]
    merged, added = dataset.merge(dataset.read_manifest(MANIFEST), rows)
    dataset.write_manifest(MANIFEST, merged)

    t = Counter((r.chip, r.family) for r in rows)
    fams = sorted({r.family for r in rows})
    print(f"{len(samples)} samples read, {n_unpacked} unpacked twins, {added} new manifest rows")
    print(f"{len({s['group'] for s in samples})} near-copy groups across {len(samples)} samples")
    print(f"label QA: {qa_counts['ok']} ok, {qa_counts['mismatch']} mismatch, "
          f"{qa_counts['unclear']} unclear (flagged, not dropped) -> {qa_path.relative_to(ROOT)}")
    for k, v in problems.items():
        print(f"  skipped {v}: {k}")
    for reason in skipped[:5]:
        print(f"  not added: {reason}")
    print("\n  chip      " + "".join(f"{f:>9}" for f in fams))
    for c in sorted({r.chip for r in rows}):
        print(f"  {c:8s}  " + "".join(f"{t[(c, f)]:>9}" for f in fams))
    print("\nNext:  phylax build   then   phylax eval")
    return 0


if __name__ == "__main__":
    sys.exit(main())
