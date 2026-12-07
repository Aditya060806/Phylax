"""Choose which MalwareBazaar samples to fetch, from metadata already saved.

    python -I scripts/select_bazaar.py [--per-chip 60] [--per-exotic 25]

Reads data/bazaar/*.json (written by scripts/bazaar_query.py; metadata only, no
malware) and writes data/bazaar/wanted.csv: the samples worth downloading.

How it chooses, per chip:
  * family from MalwareBazaar's signature (Gafgyt and Bashlite are one family,
    Tsunami and Kaiten are one family), never from the search term
  * near-duplicates collapsed first: TLSH clusters at distance 30, one sample
    per cluster, so rebuilds of one bot don't crowd out real variety
  * families get equal shares; a family short of its share hands the rest on
  * within a family, picks are spread evenly over first_seen
  * MIPS byte order guessed from the file name (mpsl/mipsel = little-endian);
    the ELF header decides for certain at import

Core chips (arm, mips, mipsel, ppc, x86, x86_64, aarch64) train and test the
model. Exotic chips (sh4, m68k, sparc) are only ever tested: the "never seen"
demo. Nothing is downloaded here.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phylax import neardup  # noqa: E402

META = ROOT / "data" / "bazaar"
CORE = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64"]
EXOTIC = ["sh4", "m68k", "sparc"]
FAMILIES = {"mirai": "mirai", "gafgyt": "gafgyt", "bashlite": "gafgyt",
            "mozi": "mozi", "tsunami": "tsunami", "kaiten": "tsunami"}
ARCH = {"ARM": "arm", "AARCH64": "aarch64", "PPC": "ppc", "I386": "x86", "X86_64": "x86_64",
        "SH": "sh4", "M68K": "m68k", "SPARC": "sparc", "MIPS": "mips"}
# file-name hints, most specific first (IoT bots are usually named after their chip)
NAME_HINTS = [("mpsl", "mipsel"), ("mipsel", "mipsel"), ("mips", "mips"), ("aarch64", "aarch64"),
              ("arm64", "aarch64"), ("x86_64", "x86_64"), ("amd64", "x86_64"), ("i686", "x86"),
              ("i586", "x86"), ("i486", "x86"), ("i386", "x86"), ("x86", "x86"), ("arm", "arm"),
              ("ppc", "ppc"), ("powerpc", "ppc"), ("sh4", "sh4"), ("m68k", "m68k"), ("sparc", "sparc")]


def name_hint(name: str) -> str | None:
    n = (name or "").lower()
    for k, v in NAME_HINTS:
        if k in n:
            return v
    return None


def chip_of(e: dict) -> tuple[str | None, str]:
    """(chip, how it was decided)."""
    arch = ARCH.get((e.get("file_arch") or "").upper())
    hint = name_hint(e.get("file_name"))
    if arch == "mips":
        return ("mipsel", "name") if hint == "mipsel" else ("mips", "name" if hint == "mips" else "guess")
    if arch:
        return arch, "file_arch"
    return (hint, "name") if hint else (None, "")


def load() -> list[dict]:
    seen: dict[str, dict] = {}
    for f in sorted(META.glob("*.json")):
        for e in json.loads(f.read_text(encoding="utf-8")):
            if (e.get("file_type") or "").lower() == "elf" and e.get("sha256_hash"):
                seen.setdefault(e["sha256_hash"], e)
    out = []
    for e in seen.values():
        fam = FAMILIES.get((e.get("signature") or "").lower())
        chip, how = chip_of(e)
        if fam and chip:
            out.append({**e, "family": fam, "chip": chip, "chip_from": how})
    return out


def spread(items: list[dict], k: int) -> list[dict]:
    items = sorted(items, key=lambda e: e.get("first_seen") or "")
    if k >= len(items):
        return items
    return [items[int((i + 0.5) * len(items) / k)] for i in range(k)]


def pick_chip(entries: list[dict], target: int) -> list[dict]:
    # one representative per near-duplicate cluster (the earliest seen)
    cl = neardup.cluster([e.get("tlsh") or "" for e in entries], neardup.NEAR)
    reps: dict[int, dict] = {}
    for e, c in zip(entries, cl):
        if c not in reps or (e.get("first_seen") or "") < (reps[c].get("first_seen") or ""):
            reps[c] = e
    by_fam = defaultdict(list)
    for e in reps.values():
        by_fam[e["family"]].append(e)
    # equal shares, unused share handed to families that have more
    share, left, fams = {}, target, sorted(by_fam, key=lambda f: len(by_fam[f]))
    for i, f in enumerate(fams):
        share[f] = min(len(by_fam[f]), left // (len(fams) - i))
        left -= share[f]
    return [e for f in fams for e in spread(by_fam[f], share[f])]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--per-chip", type=int, default=60)
    ap.add_argument("--per-exotic", type=int, default=25)
    args = ap.parse_args()
    entries = load()
    by_chip = defaultdict(list)
    for e in entries:
        by_chip[e["chip"]].append(e)
    chosen = []
    for chip in CORE + EXOTIC:
        chosen += pick_chip(by_chip.get(chip, []), args.per_chip if chip in CORE else args.per_exotic)

    out = META / "wanted.csv"
    fields = ["sha256", "chip_hint", "chip_from", "family", "signature", "first_seen", "file_name",
              "file_size", "tlsh", "role"]
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for e in chosen:
            w.writerow({"sha256": e["sha256_hash"], "chip_hint": e["chip"], "chip_from": e["chip_from"],
                        "family": e["family"], "signature": e.get("signature") or "",
                        "first_seen": e.get("first_seen") or "", "file_name": e.get("file_name") or "",
                        "file_size": e.get("file_size") or 0, "tlsh": e.get("tlsh") or "",
                        "role": "train+test" if e["chip"] in CORE else "test-only (never seen)"})

    fams = ["mirai", "gafgyt", "mozi", "tsunami"]
    t = Counter((e["chip"], e["family"]) for e in chosen)
    avail = Counter(e["chip"] for e in entries)
    print(f"{len(entries)} candidates with a known family and chip; {len(chosen)} chosen -> {out.relative_to(ROOT)}\n")
    print("| chip | role | " + " | ".join(fams) + " | chosen | candidates |")
    print("|---|---|" + "---|" * (len(fams) + 2))
    for chip in CORE + EXOTIC:
        n = sum(t[(chip, f)] for f in fams)
        role = "train+test" if chip in CORE else "never seen"
        print(f"| {chip} | {role} | " + " | ".join(str(t[(chip, f)]) for f in fams) + f" | {n} | {avail[chip]} |")
    print("\nfirst_seen range per family (chosen):")
    for f in fams:
        d = sorted(e.get("first_seen") or "" for e in chosen if e["family"] == f)
        if d:
            print(f"  {f:8s} {d[0][:10]} .. {d[-1][:10]}  ({len(d)})")
    mips_guess = sum(1 for e in chosen if e["chip"] == "mips" and e["chip_from"] == "guess")
    if mips_guess:
        print(f"\n{mips_guess} 'mips' picks have no byte-order hint; the ELF header settles it at import.")
    total = sum(int(e.get("file_size") or 0) for e in chosen)
    print(f"Download size about {total / 1e6:.0f} MB before zip compression.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
