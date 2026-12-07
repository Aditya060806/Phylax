"""Reviewer's independent, read-only checks of the user's rules (no model, no build, no eval).

Never executes a sample: files are hashed and read as bytes only.
"""
from __future__ import annotations

import csv
import hashlib
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
RUN = ROOT / ".agents" / "tasks" / "real-eval"
APPROVAL = "self-sourced from MalwareBazaar, approved by Aditya Pandey, 2026-12-06"
BANNED = re.compile(r"\bsubprocess\b|os\.system|os\.exec|os\.spawn|Popen|\beval\(|\bexec\(")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    problems = []

    # 1. no-exec gate text under phylax/ (code, strings, comments, docstrings)
    hits = []
    for p in sorted((ROOT / "phylax").rglob("*.py")):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if BANNED.search(line):
                hits.append(f"{p.relative_to(ROOT)}:{i}: {line.strip()}")
    print(f"[gate] banned-text hits under phylax/: {len(hits)}")
    for h in hits:
        print("   ", h)
    problems += hits

    # 2. features/ and lift.py identical to the baseline copy
    base = RUN / "baseline" / "phylax"
    for rel in ["lift.py", *[str(p.relative_to(ROOT / "phylax")) for p in (ROOT / "phylax" / "features").rglob("*.py")]]:
        same = sha(ROOT / "phylax" / rel) == sha(base / rel)
        print(f"[frozen] phylax/{rel}: {'identical' if same else 'CHANGED'}")
        if not same:
            problems.append(f"phylax/{rel} changed")
    fv = re.search(r'^FEATURE_VERSION = "(v\d+)"', (ROOT / "phylax" / "dataset.py").read_text(encoding="utf-8"), re.M)
    print(f"[frozen] FEATURE_VERSION = {fv.group(1) if fv else None}")
    if not fv or fv.group(1) != "v8":
        problems.append("FEATURE_VERSION is not v8")

    # 3. benign rows: byte-level and dict-level equality with the pre-malware backup
    man = (ROOT / "data" / "manifest.csv").read_text(encoding="utf-8").splitlines()
    bak = (ROOT / "data" / "manifest.pre-malware.bak.csv").read_text(encoding="utf-8").splitlines()
    print(f"[benign] header equal: {man[0] == bak[0]}")
    man_rows = list(csv.DictReader((ROOT / "data" / "manifest.csv").open(encoding="utf-8", newline="")))
    bak_rows = list(csv.DictReader((ROOT / "data" / "manifest.pre-malware.bak.csv").open(encoding="utf-8", newline="")))
    ben_now = [r for r in man_rows if r["label"] == "benign"]
    print(f"[benign] rows now {len(ben_now)}, backup {len(bak_rows)}, backup labels {Counter(r['label'] for r in bak_rows)}")
    ben_lines_now = [ln for ln in man[1:] if ",benign," in ln]
    bak_lines = bak[1:]
    print(f"[benign] raw benign lines identical and in the same order: {ben_lines_now == bak_lines}")
    print(f"[benign] as dicts keyed by sha256 identical: "
          f"{ {r['sha256']: r for r in ben_now} == {r['sha256']: r for r in bak_rows} }")
    if ben_lines_now != bak_lines:
        problems.append("benign lines differ from the backup")

    # 4. malicious rows
    mal = [r for r in man_rows if r["label"] == "malicious"]
    print(f"[malicious] rows {len(mal)}; labels in manifest {Counter(r['label'] for r in man_rows)}")
    bad_appr = [r["sha256"] for r in mal if r["approval_ref"] != APPROVAL]
    print(f"[malicious] approval_ref not exactly the user's wording: {len(bad_appr)}")
    problems += [f"approval {s}" for s in bad_appr]
    print(f"[malicious] sources {Counter(r['source'] for r in mal)}; collected {Counter(r['collected'] for r in mal)}")
    print(f"[malicious] families {Counter(r['family'] for r in mal)}")
    print(f"[malicious] packed {Counter(r['packed'] for r in mal)}; linkage {Counter(r['linkage'] for r in mal)}")
    missing, mism = [], []
    for r in mal:
        p = ROOT / r["path"]
        if not p.exists():
            missing.append(r["path"])
        elif sha(p) != r["sha256"]:
            mism.append(r["path"])
    print(f"[malicious] files missing {len(missing)}, sha mismatch {len(mism)}")
    problems += missing + mism
    pk = Counter(bool(re.fullmatch(r"mb-g\d{3}", r["package"])) for r in mal)
    print(f"[malicious] package matches mb-gNNN: {pk}")
    fs = Counter(bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", r["first_seen"])) for r in mal)
    print(f"[malicious] first_seen YYYY-MM-DD: {fs}")
    groups_by_label = {}
    for r in man_rows:
        groups_by_label.setdefault(r["package"], set()).add(r["label"])
    both = [g for g, ls in groups_by_label.items() if len(ls) > 1]
    print(f"[groups] packages holding both labels: {len(both)}")

    # 5. provenance vs manifest
    prov = list(csv.DictReader((ROOT / "samples/malicious/bazaar/provenance.csv").open(encoding="utf-8", newline="")))
    print(f"[prov] rows {len(prov)}; status {Counter(r['status'] for r in prov)}; "
          f"approval {Counter(r['approval_ref'] for r in prov)}; downloaded_at dates {Counter(r['downloaded_at'][:10] for r in prov)}")
    zips_missing = [r["zip_path"] for r in prov if not (ROOT / r["zip_path"]).exists()]
    print(f"[prov] zip files missing: {len(zips_missing)}")
    problems += zips_missing

    # 6. import_log.csv
    log = list(csv.DictReader((ROOT / "samples/malicious/bazaar_elf/import_log.csv").open(encoding="utf-8", newline="")))
    print(f"[log] rows {len(log)}; status {Counter(r['status'] for r in log)}")
    print(f"[log] twin column {Counter(r['twin'].split(' ')[0] if r['twin'] else '' for r in log)}")
    print(f"[log] unpack column {Counter(r['unpack'] for r in log)}")
    print(f"[log] qa {Counter(r['qa_agreement'] for r in log)}")
    log_shas = [r["sha256"] for r in log]
    print(f"[log] sorted by sha: {log_shas == sorted(log_shas)}; equals provenance set: {set(log_shas) == {r['sha256'] for r in prov}}")

    # 7. benign feature cache unchanged
    listed = {}
    for line in (RUN / "benign_npz_sha256.txt").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            listed[parts[-1] if len(parts[-1]) > 64 else parts[1]] = parts[0]
    print(f"[cache] listed entries: {len(listed)}; sample line: {(RUN / 'benign_npz_sha256.txt').read_text(encoding='utf-8').splitlines()[0][:150]}")

    # 8. backups
    for b in ["data/manifest.pre-malware.bak.csv", "data/manifest.after-first-import.bak.csv"]:
        print(f"[backup] {b}: {'present' if (ROOT / b).exists() else 'MISSING'}")
        if not (ROOT / b).exists():
            problems.append(f"backup missing {b}")
    after = list(csv.DictReader((ROOT / "data/manifest.after-first-import.bak.csv").open(encoding="utf-8", newline="")))
    print(f"[backup] after-first-import rows {len(after)} {Counter(r['label'] for r in after)}")

    print(f"\nPROBLEMS: {len(problems)}")
    for p in problems[:50]:
        print("   ", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
