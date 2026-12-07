"""Reviewer pass 3: independent, read-only checks of the user's rules on the data on disk.

No model, no build, no eval, no process started. Samples are hashed and read as bytes only.
"""
from __future__ import annotations

import csv
import hashlib
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
RUN = ROOT / ".agents" / "tasks" / "real-eval"
APPROVAL = "self-sourced from MalwareBazaar, approved by Aditya Pandey, 2026-12-06"


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def rows_of(p: Path) -> list[dict]:
    with p.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def main() -> int:
    problems: list[str] = []

    def check(ok: bool, text: str) -> None:
        print(("[ok]   " if ok else "[FAIL] ") + text)
        if not ok:
            problems.append(text)

    man_p, bak_p = ROOT / "data/manifest.csv", ROOT / "data/manifest.pre-malware.bak.csv"
    after_p = ROOT / "data/manifest.after-first-import.bak.csv"
    check(bak_p.exists() and after_p.exists(), "both manifest backups present")
    first_bak = ROOT / "samples/malicious/bazaar_elf.first-import.bak"
    n_first = sum(1 for p in first_bak.rglob("*") if p.is_file()) if first_bak.exists() else 0
    check(first_bak.exists(), f"bazaar_elf.first-import.bak kept ({n_first} files)")

    # benign rows: raw lines in order, and as dicts
    man_lines = man_p.read_text(encoding="utf-8").splitlines()
    bak_lines = bak_p.read_text(encoding="utf-8").splitlines()
    check(man_lines[0] == bak_lines[0], "manifest header equals the pre-malware backup header")
    man = rows_of(man_p)
    bak = rows_of(bak_p)
    ben = [r for r in man if r["label"] == "benign"]
    check(Counter(r["label"] for r in bak) == Counter({"benign": 486}), "backup holds exactly 486 benign rows")
    # raw benign lines: every manifest line whose parsed label is benign, in file order
    idx_benign = [i for i, r in enumerate(man) if r["label"] == "benign"]
    raw_benign = [man_lines[i + 1] for i in idx_benign]
    check(raw_benign == bak_lines[1:], "benign lines byte-identical to the backup, same order")
    check({r["sha256"]: r for r in ben} == {r["sha256"]: r for r in bak}, "benign rows identical as dicts by sha256")
    check(Counter(r["label"] for r in man) == Counter({"benign": 486, "malicious": 516}),
          f"manifest labels {dict(Counter(r['label'] for r in man))}")

    # provenance
    prov = rows_of(ROOT / "samples/malicious/bazaar/provenance.csv")
    pmeta = {r["sha256"]: r for r in prov}
    check(len(prov) == 479 and all(r["status"] == "ok" for r in prov), "provenance: 479 rows, all ok")
    check(all(r["approval_ref"] == APPROVAL for r in prov), "provenance: every approval_ref is the user's wording")
    zips = sorted((ROOT / "samples/malicious/bazaar").rglob("*.zip"))
    check(len(zips) == 479 and all((ROOT / r["zip_path"]).exists() for r in prov), f"479 ZIPs present ({len(zips)})")

    # import log
    log = rows_of(ROOT / "samples/malicious/bazaar_elf/import_log.csv")
    lmeta = {r["sha256"]: r for r in log}
    check(len(log) == 479 and set(lmeta) == set(pmeta), "import_log.csv: one row per provenance sample")
    check([r["sha256"] for r in log] == sorted(r["sha256"] for r in log), "import_log.csv sorted by sha256")
    twin_of = {r["unpacked_sha256"]: r["sha256"] for r in log if r["twin"] == "written"}

    # malicious rows
    mal = [r for r in man if r["label"] == "malicious"]
    check(all(r["approval_ref"] == APPROVAL for r in mal), "every malicious row carries the exact approval wording")
    check(all(r["source"] == "malwarebazaar" for r in mal), "every malicious row: source malwarebazaar")
    check(all(r["collected"] == "2026-12-06" for r in mal), "every malicious row: collected 2026-12-06")
    check(all(re.fullmatch(r"mb-g\d{3}", r["package"]) for r in mal), "every malicious row: package mb-gNNN")
    bad_meta, missing, mismatch = [], [], []
    for r in mal:
        orig = r["sha256"] if r["sha256"] in pmeta else twin_of.get(r["sha256"])
        if orig is None:
            bad_meta.append(f"{r['sha256']}: neither an original nor a written twin")
            continue
        m, lg = pmeta[orig], lmeta[orig]
        want = (m["family"], m["first_seen"][:10], m["downloaded_at"][:10], lg["group"], lg["chip"])
        got = (r["family"], r["first_seen"], r["collected"], r["package"], r["chip"])
        if want != got:
            bad_meta.append(f"{r['sha256']}: {got} != {want}")
        if orig == r["sha256"] and lg["packed"] != r["packed"]:
            bad_meta.append(f"{r['sha256']}: packed {r['packed']} != log {lg['packed']}")
        p = ROOT / r["path"]
        if not p.exists():
            missing.append(r["path"])
        elif sha(p) != r["sha256"]:
            mismatch.append(r["path"])
    check(not bad_meta, f"malicious metadata = provenance/log of the original ({len(bad_meta)} differ)")
    for b in bad_meta[:10]:
        print("       ", b)
    check(not missing and not mismatch, f"malicious files present with matching sha256 ({len(missing)} missing, "
                                        f"{len(mismatch)} mismatched)")
    locked = sorted((ROOT / "samples/malicious/bazaar_elf").rglob("*.bin.locked"))
    check({p.relative_to(ROOT).as_posix() for p in locked} == {r["path"] for r in mal},
          f"locked files == malicious row paths ({len(locked)} files)")
    check(len({r["sha256"] for r in man}) == len(man), "no duplicate sha256 in the manifest")
    labels_by_pkg = defaultdict(set)
    for r in man:
        labels_by_pkg[r["package"]].add(r["label"])
    check(not [g for g, s in labels_by_pkg.items() if len(s) > 1], "no package holds both labels")

    # iteration-2 re-import left the data byte-identical
    snap = RUN / "iter2_pre_import"
    pairs = [(snap / "manifest.csv", man_p), (snap / "label_qa.csv", ROOT / "samples/malicious/bazaar_elf/label_qa.csv"),
             (snap / "import_log.csv", ROOT / "samples/malicious/bazaar_elf/import_log.csv")]
    for a, b in pairs:
        check(sha(a) == sha(b), f"{b.name} identical to the pre-iteration-2 snapshot")

    # feature cache: the 486 benign .npz unchanged, nothing else yet
    listed = {}
    for line in (RUN / "benign_npz_sha256.txt").read_text(encoding="utf-8").splitlines():
        h, name = line.split()
        listed[name] = h
    cache = ROOT / ".cache/features/v8"
    present = {p.name: p for p in cache.glob("*.npz")}
    changed = [n for n, h in listed.items() if n not in present or sha(present[n]) != h]
    check(len(listed) == 486 and not changed, f"486 benign .npz hashes unchanged ({len(changed)} changed/missing)")
    extra = sorted(set(present) - set(listed))
    print(f"       .npz in cache: {len(present)}; not in the benign list: {len(extra)}")
    ben_sha = {r["sha256"] for r in ben}
    check({n[:-4] for n in listed} == ben_sha, "the listed .npz are exactly the benign rows")
    mal_cached = sum(1 for r in mal if r["sha256"] + ".npz" in present)
    print(f"       malicious rows with a cached .npz: {mal_cached} of {len(mal)} (build not run yet)")

    print(f"\nPROBLEMS: {len(problems)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
