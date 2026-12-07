"""Import downloaded MalwareBazaar ZIPs into the PHYLAX corpus, in one step.

    python -I scripts/import_bazaar.py [--zips samples/malicious/bazaar] [--out samples/malicious/bazaar_elf]
                                       [--manifest data/manifest.csv] [--upx tools/upx/upx.exe]

For every sample that scripts/fetch_bazaar.py logged as downloaded (status "ok"
in <zips>/provenance.csv), in SHA256 order:
  1. read the ELF straight out of the AES-encrypted ZIP (password "infected") in
     memory, with pyzipper; the stdlib zipfile cannot decrypt AES. A missing or
     locked ZIP (antivirus quarantine?), any other read error, a parse that
     raises, or a provenance row without approval_ref or download date stops the
     run before anything is written, so a transient failure can never silently
     drop a sample
  2. keep programs only. The chip comes from the ELF header (MalwareBazaar's label
     is only a hint). Excluded, with the reason in import_log.csv: a ZIP that does
     not hold exactly one file or cannot be decrypted, a file that is not an ELF or
     does not match its SHA256, an unsupported chip (64-bit PPC64 and SPARC V9), a
     relocatable object or a shared library. Static-PIE counts as a program
     (phylax.dataset.non_program_reason)
  3. unpack each UPX-packed sample once (repair_upx in memory, then `upx -d`,
     which only decompresses). The unpacked twin is kept only if it parses, is a
     program and has the original's chip. Every outcome goes to import_log.csv,
     with upx's own message when it refuses
  4. group near-copies on CONTENT, across all families at once: a TLSH digest we
     compute over the unpacked bytes (else the raw bytes, else MalwareBazaar's
     TLSH), clustered at distance <= 50, gives the group `mb-gNNN`, which becomes
     the manifest's `package`. Every train/test split respects it, so variants of
     one bot stay on one side even when MalwareBazaar tags them with different
     families, and a packed build groups with its unpacked relatives
  5. write each original read-only as <out>/<chip>/<group>__<sha256>.bin.locked
     and its twin as <group>__<sha256>__unpacked.bin.locked. A twin whose bytes
     equal a selected original (whose own metadata then wins) or an earlier twin
     is logged as a duplicate, not written. Before anything is written, the
     *.bin.locked files already under <out> are compared with the expected set:
     a stray file, or one with different bytes, stops the run
  6. label QA: verify each sample's static family markers (on the unpacked bytes
     when there are any) against MalwareBazaar's tag and write the evidence to
     label_qa.csv. Disagreements are FLAGGED, never dropped, and never reach the
     model
  7. replace the import's own rows in the manifest (source "malwarebazaar") and
     leave every other row untouched: one row per written file, label malicious,
     with family, first_seen, approval_ref and the download date as `collected`
     from provenance.csv (a twin carries its original's), and package = group.
     A new row whose SHA256 is already in the manifest from another source stops
     the run
  8. write import_log.csv (one row per downloaded sample, no timestamps) and print
     a summary: samples read, imported and excluded by reason, unpack outcomes,
     twins, groups and groups that mix families, label QA, chip x family, rows
     added and replaced

Re-running gives byte-identical files, logs and manifest. Nothing is executed:
samples are only read as bytes. `upx -d` is the only program started, and it only
decompresses. Lives outside the phylax package, which never starts a process.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import re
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
from phylax.ingest import parse_elf  # noqa: E402
from scratch import project_scratch  # noqa: E402

lief.logging.disable()
PASSWORD = b"infected"
GROUP_DISTANCE = 50  # looser than selection (30): grouping errs towards keeping relatives together
MANIFEST = ROOT / "data" / "manifest.csv"
SOURCE = "malwarebazaar"
UPX_TIMEOUT = 120  # seconds
QA_FIELDS = ["sha256", "mb_family", "verified_family", "evidence", "agreement"]
LOG_FIELDS = ["sha256", "mb_family", "signature", "first_seen", "chip", "status", "reason", "packed", "unpack",
              "unpacked_sha256", "twin", "group", "qa_agreement", "qa_family"]


def lock_write(path: Path, data: bytes) -> None:
    """Write `data` read-only. An existing file is left alone: main() has already
    checked that it holds exactly these bytes."""
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, stat.S_IREAD)


def unpack_with_status(upx: str | None, data: bytes) -> tuple[bytes | None, str]:
    """Unpack a UPX-packed sample: repair tampered headers in memory, then `upx -d`
    (decompression only) on a scratch copy. Returns (unpacked bytes or None, status),
    the status being "not packed", "no upx", "ok", "failed: <upx's last message
    line>", "failed: timeout" or "failed: output still looks packed"."""
    info = packing.detect(data)
    if info.packer == "none":
        return None, "not packed"
    if info.packer not in ("upx", "upx-tampered"):
        return None, f"not upx ({info.packer} packer)"
    if not upx:
        return None, "no upx"
    fixed = packing.repair_upx(data, info) or data
    with project_scratch() as tmp:
        (tmp / "in").write_bytes(fixed)
        # relative names, run inside the scratch dir: upx's messages then never
        # contain the random scratch path, so the import log is the same every run
        try:
            r = subprocess.run([upx, "-d", "-q", "-o", "out", "in"], cwd=tmp, capture_output=True,
                               timeout=UPX_TIMEOUT)
        except subprocess.TimeoutExpired:
            return None, "failed: timeout"
        out = tmp / "out"
        if r.returncode != 0 or not out.exists():
            text = (r.stderr or r.stdout or b"").decode("utf-8", "replace")
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            return None, "failed: " + (lines[-1] if lines else f"upx exit code {r.returncode}")
        unpacked = out.read_bytes()
    if packing.detect(unpacked).packed:
        return None, "failed: output still looks packed"
    return unpacked, "ok"


def unpack(upx: str | None, data: bytes) -> bytes | None:
    """The unpacked bytes of a UPX-packed sample, or None (unpack_with_status says why)."""
    return unpack_with_status(upx, data)[0]


def group_names(digests: list[str]) -> list[str]:
    """Near-copy group per digest, clustered over ALL samples at once: the same bot
    tagged with two families must still land on one side of every split."""
    return ["mb-g%03d" % c for c in neardup.cluster(digests, GROUP_DISTANCE)]


def _show(p: Path) -> str:
    try:
        return str(Path(p).relative_to(ROOT))
    except ValueError:
        return str(p)


def _read_zip(zp: Path) -> tuple[bytes | None, str | None]:
    """(file bytes, None), or (None, exclusion reason) for a bad ZIP. OSError
    (missing, locked, read failure) and MemoryError propagate: they say nothing
    about the sample, so they must never turn into an exclusion."""
    try:
        with pyzipper.AESZipFile(zp) as z:
            members = [i for i in z.infolist() if not i.is_dir()]
            if len(members) != 1:
                return None, f"zip has {len(members)} files (expected 1)"
            return z.read(members[0], pwd=PASSWORD), None
    except (OSError, MemoryError):
        raise
    except Exception as e:  # bad password, corrupt archive, unsupported method, ...
        return None, f"unreadable zip: {type(e).__name__}"


def _program_problem(binary) -> tuple[str, str | None]:
    """(chip, None) for a program on a supported chip, else (chip or "", reason)."""
    if binary is None:
        return "", "not a parseable ELF"
    try:
        chip = detect(binary).name
    except ValueError as e:  # e.g. "unsupported architecture: ARCH.PPC64 (64-bit)"
        return "", str(e)
    return chip, dataset.non_program_reason(binary)


def _sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def _stop(lines: list[str], message: str) -> None:
    for line in lines:
        print(f"  {line}")
    sys.exit(message)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--zips", default="samples/malicious/bazaar")
    ap.add_argument("--out", default="samples/malicious/bazaar_elf")
    ap.add_argument("--manifest", default=str(MANIFEST))
    ap.add_argument("--upx", default=str(ROOT / "tools/upx/upx.exe"))
    args = ap.parse_args(argv)
    zdir, odir, manifest = ROOT / args.zips, ROOT / args.out, ROOT / args.manifest
    prov = zdir / "provenance.csv"
    if not prov.exists():
        sys.exit(f"{_show(prov)} not found: download first with scripts/fetch_bazaar.py")
    upx = str(Path(args.upx).resolve()) if Path(args.upx).exists() else shutil.which("upx")
    if not upx:
        print("upx not found: packed samples are imported packed only (no unpacked twin)")

    meta = {}
    with prov.open(newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["status"] == "ok":
                meta[r["sha256"]] = r
    bad = [f"{sha}: approval_ref or downloaded_at (YYYY-MM-DD...) missing in provenance.csv"
           for sha, m in sorted(meta.items())
           if not (m.get("approval_ref") or "").strip()
           or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", (m.get("downloaded_at") or "")[:10])]
    if bad:
        _stop(bad, f"{len(bad)} provenance row(s) incomplete: nothing written")

    # 1-2: read every sample in memory; programs on a supported chip are imported
    samples, fatal = [], []
    for sha, m in sorted(meta.items()):
        s = {"sha": sha, "meta": m, "status": "excluded", "reason": "", "chip": "", "packed": "",
             "unpack": "", "usha": "", "twin": "", "group": "", "qa": {}, "data": None, "unpacked": None}
        samples.append(s)
        try:
            data, reason = _read_zip(ROOT / m["zip_path"])
        except (OSError, MemoryError) as e:
            fatal.append(f"{sha} {m['zip_path']}: {type(e).__name__}: {e}")
            continue
        if reason is None and data[:4] != b"\x7fELF":
            reason = "not an ELF"
        if reason is None and hashlib.sha256(data).hexdigest() != sha:
            reason = "hash mismatch"
        if reason is None:
            s["packed"] = packing.detect(data).packer
            try:
                binary = parse_elf(data)
            except Exception as e:  # may be transient (memory): never an exclusion
                fatal.append(f"{sha}: parse_elf raised {type(e).__name__}: {e}")
                continue
            s["chip"], reason = _program_problem(binary)
            del binary
        if reason is not None:
            s["reason"] = reason
            continue
        s["status"], s["data"] = "imported", data
    if fatal:
        _stop(fatal, f"{len(fatal)} sample(s) could not be read or parsed (antivirus quarantine? "
                     "memory?): nothing written; stop and report")
    imported = [s for s in samples if s["status"] == "imported"]

    # 3: unpack each packed sample once; the twin must be a program on the same chip
    for s in imported:
        u, s["unpack"] = unpack_with_status(upx, s["data"])
        if u is None:
            continue
        s["usha"] = hashlib.sha256(u).hexdigest()
        try:
            twin = parse_elf(u)
        except Exception as e:
            fatal.append(f"{s['sha']} twin {s['usha']}: parse_elf raised {type(e).__name__}: {e}")
            continue
        chip, problem = _program_problem(twin)
        del twin
        if problem is None and chip != s["chip"]:
            problem = f"chip {chip}, original {s['chip']}"
        if problem is None:
            s["unpacked"] = u
        else:
            s["twin"] = f"dropped: {problem}"
    if fatal:
        _stop(fatal, f"{len(fatal)} unpacked twin(s) could not be parsed: nothing written; stop and report")
    originals = {s["sha"] for s in imported}
    twin_owner = {}  # sha of a written twin -> its original
    for s in imported:
        if s["unpacked"] is None:
            continue
        if s["usha"] in originals:
            s["twin"] = f"identical to selected original {s['usha']}"
        elif s["usha"] in twin_owner:
            s["twin"] = f"identical to twin of {twin_owner[s['usha']]}"
        else:
            twin_owner[s["usha"]] = s["sha"]
            s["twin"] = "written"

    # 4: near-copy groups over all samples, on content (the unpacked bytes when there are any)
    digests = []
    for s in imported:
        content = s["unpacked"] if s["unpacked"] is not None else s["data"]
        digests.append(neardup.digest(content) or s["meta"].get("tlsh") or "")
    for s, g in zip(imported, group_names(digests)):
        s["group"] = g

    # 6: label QA / attribution evidence, never fed to the model (family_sig is bytes-only)
    for s in imported:
        content = s["unpacked"] if s["unpacked"] is not None else s["data"]
        v = family_sig.verify(content)
        fam = s["meta"]["family"]
        agreement = "unclear" if v.is_unclear else ("ok" if v.agrees_with(fam) else "mismatch")
        s["qa"] = {"sha256": s["sha"], "mb_family": fam, "verified_family": v.family,
                   "evidence": ";".join(v.evidence), "agreement": agreement}

    # 5 (checks first): expected files, sha collisions with other sources, stale files
    expected = {}  # path -> (sha256, bytes, sample)
    for s in imported:
        name = f"{s['group']}__{s['sha']}"
        expected[odir / s["chip"] / f"{name}.bin.locked"] = (s["sha"], s["data"], s)
        if s["twin"] == "written":
            expected[odir / s["chip"] / f"{name}__unpacked.bin.locked"] = (s["usha"], s["unpacked"], s)
    existing = dataset.read_manifest(manifest)
    keep = [r for r in existing if r.source != SOURCE]
    old = [r for r in existing if r.source == SOURCE]
    clash = sorted({sha for sha, _, _ in expected.values()} & {r.sha256 for r in keep})
    if clash:
        _stop([f"{sha} is already in the manifest from another source" for sha in clash],
              f"{len(clash)} SHA256 collision(s) with {_show(manifest)}: nothing written")
    present = sorted(odir.rglob("*.bin.locked")) if odir.exists() else []
    stray = [f"stray file: {_show(p)}" for p in present if p not in expected]
    changed = [f"different bytes: {_show(p)}" for p in present if p in expected and _sha_file(p) != expected[p][0]]
    if stray or changed:
        _stop(stray + changed, f"{len(stray)} stray and {len(changed)} changed file(s) under {_show(odir)} "
                               "(an earlier import?): nothing written; move them away and re-run")

    for p, (_, data, _) in expected.items():
        lock_write(p, data)

    # 7: one manifest row per written file, metadata from provenance.csv
    rows = []
    for p in sorted(expected):
        sha, _, s = expected[p]
        m = s["meta"]
        row, reason = dataset.row_from_file(p, "malicious", SOURCE, root=ROOT, family=m["family"],
                                            approval_ref=m["approval_ref"], collected=m["downloaded_at"][:10])
        if row is None or row.sha256 != sha:
            sys.exit(f"{_show(p)} was classified as a program but row_from_file says {reason!r}: "
                     "inconsistency; manifest not written")
        row.first_seen = (m.get("first_seen") or "")[:10]
        row.package = s["group"]
        rows.append(row)

    odir.mkdir(parents=True, exist_ok=True)
    qa_path, log_path = odir / "label_qa.csv", odir / "import_log.csv"
    _write_csv(qa_path, QA_FIELDS, [s["qa"] for s in imported])
    _write_csv(log_path, LOG_FIELDS, [{
        "sha256": s["sha"], "mb_family": s["meta"].get("family", ""), "signature": s["meta"].get("signature", ""),
        "first_seen": (s["meta"].get("first_seen") or "")[:10], "chip": s["chip"], "status": s["status"],
        "reason": s["reason"], "packed": s["packed"], "unpack": s["unpack"], "unpacked_sha256": s["usha"],
        "twin": s["twin"], "group": s["group"], "qa_agreement": s["qa"].get("agreement", ""),
        "qa_family": s["qa"].get("verified_family", "")} for s in samples])
    dataset.write_manifest(manifest, keep + rows)

    # 8: summary
    excluded = Counter(s["reason"] for s in samples if s["status"] == "excluded")
    print(f"{len(samples)} samples read, {len(imported)} imported, {sum(excluded.values())} excluded")
    for reason, n in sorted(excluded.items()):
        print(f"  excluded {n:3d}: {reason}")
    outcomes = Counter((s["meta"]["family"], s["packed"], s["unpack"]) for s in imported if s["packed"] != "none")
    print(f"unpack outcomes for {sum(outcomes.values())} packed samples (family, packer, status):")
    for (fam, packer, status), n in sorted(outcomes.items()):
        print(f"  {n:3d}  {fam:8s} {packer:13s} {status}")
    twins = Counter()
    for s in imported:
        t = s["twin"]
        twins["written" if t == "written" else "original" if t.startswith("identical to selected original")
              else "twin" if t.startswith("identical to twin") else "dropped" if t else "none"] += 1
        if t.startswith("dropped"):
            print(f"  twin of {s['sha']} {t}")
    print(f"unpacked twins: {twins['written']} written; not written: {twins['original']} identical to a "
          f"selected original, {twins['twin']} identical to another sample's twin, {twins['dropped']} dropped")
    members = defaultdict(list)
    for s in imported:
        members[s["group"]].append(s["meta"]["family"])
    mixed = {g: fams for g, fams in members.items() if len(set(fams)) > 1}
    print(f"{len(members)} near-copy groups over {len(imported)} samples; {len(mixed)} groups "
          f"({sum(len(f) for f in mixed.values())} samples) mix MalwareBazaar families")
    qa = Counter(s["qa"]["agreement"] for s in imported)
    print(f"label QA: {qa['ok']} ok, {qa['mismatch']} mismatch, {qa['unclear']} unclear "
          f"(flagged, not dropped) -> {_show(qa_path)}")
    t = Counter((r.chip, r.family) for r in rows)
    fams = sorted({r.family for r in rows})
    print("\n  chip      " + "".join(f"{f:>9}" for f in fams) + "    total")
    for c in sorted({r.chip for r in rows}):
        print(f"  {c:8s}  " + "".join(f"{t[(c, f)]:>9}" for f in fams) + f"{sum(t[(c, f)] for f in fams):>9}")
    old_shas, new_shas = {r.sha256 for r in old}, {r.sha256 for r in rows}
    print(f"\nmanifest {_show(manifest)}: {len(rows)} MalwareBazaar rows ({len(new_shas - old_shas)} new, "
          f"{len(new_shas & old_shas)} replaced, {len(old_shas - new_shas)} earlier rows removed); "
          f"{len(keep)} other rows untouched")
    print(f"per-sample decisions -> {_show(log_path)}")
    print("\nNext:  phylax build   then   phylax eval")
    return 0


if __name__ == "__main__":
    sys.exit(main())
