"""Read-only spot checks for the write-up review (review-report.md).

Reads data/manifest.csv, data/bazaar/wanted.csv, samples/malicious/bazaar_elf/import_log.csv,
label_qa.csv (current and first import) and the first 64 bytes of each manifest file (ELF header
only). Trains nothing, executes nothing, writes only review_report_check.out.txt next to itself.
"""
from __future__ import annotations

import csv
import statistics
import struct
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
OUT = Path(__file__).with_name("review_report_check.out.txt")
CORE = ("arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64")
lines: list[str] = []


def p(*a):
    lines.append(" ".join(str(x) for x in a))


def read(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def e_type(path: Path):
    with open(path, "rb") as f:
        h = f.read(64)
    if h[:4] != b"\x7fELF":
        return None
    end = "<" if h[5] == 1 else ">"
    return struct.unpack(end + "H", h[16:18])[0]


man = read(ROOT / "data/manifest.csv")
ben = [r for r in man if r["label"] == "benign"]
mal = [r for r in man if r["label"] == "malicious"]
p("rows", len(man), "benign", len(ben), "malicious", len(mal))

# --- clean composition
p("\n## benign by chip x source (linkage, packed)")
for chip in sorted({r["chip"] for r in ben}):
    rs = [r for r in ben if r["chip"] == chip]
    p(chip, len(rs), dict(Counter(r["source"] for r in rs)), dict(Counter(r["linkage"] for r in rs)),
      dict(Counter(r["packed"] for r in rs)))
core_ben = [r for r in ben if r["chip"] in CORE]
p("core benign", len(core_ben), "packages", len({r["package"] for r in core_ben}),
  "dynamic", sum(r["linkage"] == "dynamic" for r in core_ben),
  "static", sum(r["linkage"] == "static" for r in core_ben))
p("\n## never-seen benign programs (KB = 1024 B)")
for chip in ("sh4", "m68k", "sparc"):
    rs = sorted((r for r in ben if r["chip"] == chip), key=lambda r: -int(r["size"]))
    p(chip, [(Path(r["path"]).name, round(int(r["size"]) / 1024)) for r in rs])
    p("   >= 700 KB:", sum(int(r["size"]) >= 700 * 1024 for r in rs))

# --- static-PIE by header (ET_DYN with static linkage)
p("\n## ELF type DYN with linkage static")
for lab, rs in (("benign", ben), ("malicious", mal)):
    c = Counter()
    for r in rs:
        if e_type(ROOT / r["path"]) == 3 and r["linkage"] == "static":
            c[r["chip"]] += 1
    p(lab, sum(c.values()), "core", sum(v for k, v in c.items() if k in CORE), dict(c))

# --- dynamic malware by family
p("\n## dynamic malicious by family", dict(Counter(r["family"] for r in mal if r["linkage"] == "dynamic")))

# --- groups
p("\n## groups")
by_g = defaultdict(list)
for r in man:
    by_g[r["package"]].append(r)
p("packages spanning two chips (malicious):",
  [g for g, rs in by_g.items() if rs[0]["label"] == "malicious" and len({x["chip"] for x in rs}) > 1])
p("packages spanning two chips (benign):",
  len([g for g, rs in by_g.items() if rs[0]["label"] == "benign" and len({x["chip"] for x in rs}) > 1]))
p("packages holding both labels:", [g for g, rs in by_g.items() if len({x["label"] for x in rs}) > 1])
p("mb-g043 rows in manifest order:", [(x["chip"], x["family"], x["first_seen"]) for x in by_g.get("mb-g043", [])])

# --- import log, wanted
log = read(ROOT / "samples/malicious/bazaar_elf/import_log.csv")
want = {r["sha256"]: r for r in read(ROOT / "data/bazaar/wanted.csv")}
p("\n## chip moves (wanted chip_hint -> import_log chip), imported only")
moves = Counter((want[r["sha256"]]["chip_hint"], r["chip"]) for r in log
                if r["status"] == "imported" and want[r["sha256"]]["chip_hint"] != r["chip"])
p(sum(moves.values()), dict(moves))
p("excluded: (reason, family, chip_hint):",
  dict(Counter((r["reason"], r["mb_family"], want[r["sha256"]]["chip_hint"]) for r in log if r["status"] == "excluded")))
p("tsunami signatures (imported):", dict(Counter(r["signature"] for r in log if r["status"] == "imported" and r["mb_family"] == "tsunami")))
p("signatures (imported, all):", dict(Counter((r["mb_family"], r["signature"]) for r in log if r["status"] == "imported")))

# --- first_seen
p("\n## first_seen (imported originals)")
for fam in ("mirai", "gafgyt", "mozi", "tsunami"):
    fs = sorted(r["first_seen"][:10] for r in log if r["status"] == "imported" and r["mb_family"] == fam)
    p(fam, len(fs), fs[0], fs[-1], "2026:", sum(x.startswith("2026") for x in fs))

# --- label QA
qa = read(ROOT / "samples/malicious/bazaar_elf/label_qa.csv")
p("\n## label QA (current)", len(qa))
for fam in ("mirai", "gafgyt", "mozi", "tsunami"):
    rs = [r for r in qa if r["mb_family"] == fam]
    p(fam, len(rs), dict(Counter(r["agreement"] for r in rs)), dict(Counter(r["verified_family"] or "(unclear)" for r in rs)))
qa1 = read(ROOT / "samples/malicious/bazaar_elf.first-import.bak/label_qa.csv")
rel = [r["sha256"] for r in log if r["reason"].startswith("relocatable")]
p("first-import label QA rows", len(qa1), dict(Counter(r["agreement"] for r in qa1)))
p("first-import QA of the 4 REL:", [(r["sha256"][:12], r["agreement"], r["verified_family"]) for r in qa1 if r["sha256"] in rel])
p("first-import tsunami ok:", sum(r["mb_family"] == "tsunami" and r["agreement"] == "ok" for r in qa1))

# --- never-seen malware
ns_mal = [r for r in mal if r["chip"] in ("sh4", "m68k", "sparc")]
p("\n## never-seen malware", len(ns_mal), "median KB", round(statistics.median(int(r["size"]) for r in ns_mal) / 1024),
  "packed", dict(Counter(r["packed"] for r in ns_mal)))

# --- collected / approval
p("\n## malicious collected", dict(Counter(r["collected"] for r in mal)))
p("malicious approval_ref", dict(Counter(r["approval_ref"] for r in mal)))

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
