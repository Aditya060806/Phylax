"""Check the regenerated malicious manifest rows (FEAT-002, plan.md item 12) and print the
composition tables the write-up needs. Sample files are only read as bytes.

Exit 1 on any failed check. The same text is written, in UTF-8, to RUN/verify_manifest.out.txt.
"""
from __future__ import annotations

import csv
import hashlib
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
sys.path.insert(0, str(ROOT))

APPROVAL = "self-sourced from MalwareBazaar, approved by Aditya Pandey, 2026-12-06"
COLLECTED = "2026-12-06"
FAMILIES = ["mirai", "gafgyt", "mozi", "tsunami"]
CHIPS = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64", "sh4", "m68k", "sparc"]
OUT = ROOT / "samples" / "malicious" / "bazaar_elf"
FIRST = ROOT / "samples" / "malicious" / "bazaar_elf.first-import.bak"
PROVENANCE = ROOT / "samples" / "malicious" / "bazaar" / "provenance.csv"

LINES: list[str] = []


def say(text: str = "") -> None:
    print(text, flush=True)
    LINES.append(text)


def read_csv(p: Path) -> list[dict]:
    with p.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def table(title: str, rows: list[str], cols: list[str], cell) -> None:
    say(f"\n{title}")
    say("| " + " | ".join([""] + cols + ["total"]) + " |")
    say("|" + "---|" * (len(cols) + 2))
    totals = Counter()
    for r in rows:
        vals = [cell(r, c) for c in cols]
        for c, v in zip(cols, vals):
            totals[c] += v
        say(f"| {r} | " + " | ".join(str(v) for v in vals) + f" | {sum(vals)} |")
    say("| **total** | " + " | ".join(str(totals[c]) for c in cols) + f" | {sum(totals.values())} |")


def main() -> int:
    import lief

    from phylax import dataset
    from phylax.archs import detect
    from phylax.ingest import parse_elf

    failures: list[str] = []

    def check(ok: bool, what: str, details: list[str] = ()) -> None:
        say(f"[{'ok' if ok else 'FAIL'}] {what}")
        if not ok:
            failures.append(what)
            for d in list(details)[:20]:
                say(f"       {d}")

    say("verify_manifest: data/manifest.csv against samples/malicious/bazaar_elf and its logs")
    cur = read_csv(ROOT / "data" / "manifest.csv")
    pre = read_csv(ROOT / "data" / "manifest.pre-malware.bak.csv")
    cur_benign = [r for r in cur if r["label"] == "benign"]
    cur_b = {r["sha256"]: r for r in cur_benign}
    pre_b = {r["sha256"]: r for r in pre if r["label"] == "benign"}
    check(cur_b == pre_b and len(cur_b) == len(cur_benign),
          f"benign rows identical to data/manifest.pre-malware.bak.csv as dicts by sha256 "
          f"({len(cur_benign)} rows now, {len(pre_b)} in the backup)",
          [f"differs: {s}" for s in sorted(set(cur_b) ^ set(pre_b) | {s for s in cur_b if s in pre_b and cur_b[s] != pre_b[s]})])
    check({r["label"] for r in cur} <= {"benign", "malicious"}, "labels are benign or malicious only")

    rows = [r for r in dataset.read_manifest(ROOT / "data" / "manifest.csv") if r.label == "malicious"]
    say(f"\n{len(rows)} malicious rows")
    problems = defaultdict(list)
    for r in rows:
        if r.source != "malwarebazaar":
            problems["source"].append(r.sha256)
        if r.approval_ref != APPROVAL:
            problems["approval_ref"].append(r.sha256)
        if r.family not in FAMILIES:
            problems["family"].append(f"{r.sha256} {r.family!r}")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", r.first_seen):
            problems["first_seen"].append(f"{r.sha256} {r.first_seen!r}")
        if r.collected != COLLECTED:
            problems["collected"].append(f"{r.sha256} {r.collected!r}")
        if not re.fullmatch(r"mb-g\d{3}", r.package):
            problems["package"].append(f"{r.sha256} {r.package!r}")
        p = ROOT / r.path
        if not r.path.startswith(f"samples/malicious/bazaar_elf/{r.chip}/") or not p.is_file():
            problems["file under bazaar_elf/<chip>/"].append(f"{r.sha256} {r.path}")
            continue
        raw = p.read_bytes()
        if hashlib.sha256(raw).hexdigest() != r.sha256:
            problems["file sha256"].append(r.path)
        b = parse_elf(raw)
        try:
            chip = detect(b).name if b is not None else None
        except ValueError as e:
            chip = str(e)
        if chip != r.chip:
            problems["chip from the ELF header"].append(f"{r.path}: {chip}")
        if b is None or dataset.non_program_reason(b) is not None:
            problems["is a program"].append(f"{r.path}: {None if b is None else dataset.non_program_reason(b)}")
        del b
    for what in ["source", "approval_ref", "family", "first_seen", "collected", "package",
                 "file under bazaar_elf/<chip>/", "file sha256", "chip from the ELF header", "is a program"]:
        check(not problems[what], f"every malicious row: {what}", problems[what])
    dup = [s for s, n in Counter(r.sha256 for r in rows).items() if n > 1]
    check(not dup, "no duplicate sha256 among malicious rows", dup)
    all_dup = [s for s, n in Counter(r["sha256"] for r in cur).items() if n > 1]
    check(not all_dup, "no duplicate sha256 in the whole manifest", all_dup)

    locked = sorted(str(p.relative_to(ROOT)).replace("\\", "/") for p in OUT.rglob("*.bin.locked"))
    paths = Counter(r.path for r in rows)
    check(set(locked) == set(paths) and all(n == 1 for n in paths.values()),
          f"every *.bin.locked under bazaar_elf belongs to exactly one row ({len(locked)} files, {len(paths)} row paths)",
          sorted(set(locked) ^ set(paths)))

    log = read_csv(OUT / "import_log.csv")
    qa = read_csv(OUT / "label_qa.csv")
    prov = {r["sha256"] for r in read_csv(PROVENANCE) if r["status"] == "ok"}
    imported = [r for r in log if r["status"] == "imported"]
    excluded = [r for r in log if r["status"] == "excluded"]
    written = [r for r in imported if r["twin"] == "written"]
    check(len(log) == 479 and {r["sha256"] for r in log} == prov,
          f"import_log.csv has one row per provenance sample ({len(log)} rows, {len(prov)} provenance samples)")
    check(len(imported) + len(excluded) == len(log) == 479,
          f"imported + excluded = 479 ({len(imported)} + {len(excluded)})")
    check(all(r["reason"] for r in excluded) and not any(r["reason"] for r in imported),
          "every exclusion has a reason, no imported sample has one")
    check(len(rows) == len(imported) + len(written),
          f"malicious rows = imported + written twins ({len(rows)} = {len(imported)} + {len(written)})")
    check({r.sha256 for r in rows} == {r["sha256"] for r in imported} | {r["unpacked_sha256"] for r in written},
          "malicious row sha256 set = imported originals + written twins")
    check([r["sha256"] for r in qa] == sorted(r["sha256"] for r in imported),
          f"label_qa.csv has one row per imported sample, sorted ({len(qa)} rows)")
    failed_unpacks = [r for r in imported if r["unpack"].startswith("failed")]
    check(all(len(r["unpack"]) > len("failed: ") for r in failed_unpacks),
          f"every failed unpack carries upx's message ({len(failed_unpacks)} failed)")

    # ---- composition tables
    twin = {r.sha256: r.path.endswith("__unpacked.bin.locked") for r in rows}
    by_chip_fam = Counter((r.chip, r.family) for r in rows)
    chips = [c for c in CHIPS if any(r.chip == c for r in rows)] + sorted({r.chip for r in rows} - set(CHIPS))
    table("Malicious rows, chip x family (originals + unpacked twins)", chips, FAMILIES,
          lambda ch, f: by_chip_fam[(ch, f)])
    kind = Counter((r.chip, "unpacked twin" if twin[r.sha256] else
                    ("never packed" if r.packed == "none" else r.packed)) for r in rows)
    table("Malicious rows, chip x packed state", chips, ["never packed", "upx", "upx-tampered", "unpacked twin"],
          lambda ch, k: kind[(ch, k)])
    other = sorted({k for _, k in kind} - {"never packed", "upx", "upx-tampered", "unpacked twin"})
    if other:
        say(f"other packed states: {other}")
    link = Counter((r.chip, r.linkage) for r in rows)
    table("Malicious rows, chip x linkage", chips, ["static", "dynamic"], lambda ch, k: link[(ch, k)])
    orig = Counter((r["chip"], r["mb_family"]) for r in imported)
    table("Imported originals (no twins), chip x family", chips, FAMILIES, lambda ch, f: orig[(ch, f)])

    members = defaultdict(list)
    for r in imported:
        members[r["group"]].append(r["mb_family"])
    sizes = Counter(len(v) for v in members.values())
    mixed = {g: v for g, v in members.items() if len(set(v)) > 1}
    say(f"\nnear-copy groups: {len(members)} over {len(imported)} imported samples "
        f"({len({r.package for r in rows})} distinct packages among the rows)")
    say("  group size histogram (samples per group): " + ", ".join(f"{k}: {sizes[k]}" for k in sorted(sizes)))
    say(f"  groups mixing MalwareBazaar families: {len(mixed)} ({sum(len(v) for v in mixed.values())} samples)")
    for g in sorted(mixed):
        say(f"    {g}: " + ", ".join(f"{f} {n}" for f, n in sorted(Counter(mixed[g]).items())))

    say(f"\nexclusions ({len(excluded)}):")
    for (reason, fam), n in sorted(Counter((r["reason"], r["mb_family"]) for r in excluded).items()):
        say(f"  {n:3d}  {fam:8s} {reason}")
    say("\nunpack outcomes of packed imported samples (family, packer, status):")
    for (fam, packer, st), n in sorted(Counter((r["mb_family"], r["packed"], r["unpack"])
                                              for r in imported if r["packed"] != "none").items()):
        say(f"  {n:3d}  {fam:8s} {packer:13s} {st}")
    say("\ntwin outcomes:")
    for t, n in sorted(Counter(re.sub(r" [0-9a-f]{64}$", " <sha>", r["twin"]) for r in imported if r["twin"]).items()):
        say(f"  {n:3d}  {t}")
    say("\nlabel QA (family x agreement), evidence only:")
    agree = Counter((r["mb_family"], r["qa_agreement"]) for r in imported)
    for f in FAMILIES:
        say(f"  {f:8s} ok {agree[(f, 'ok')]:3d}  mismatch {agree[(f, 'mismatch')]:3d}  unclear {agree[(f, 'unclear')]:3d}")
    conf = Counter((r["mb_family"], r["qa_family"] or "(unclear)") for r in imported)
    say("  confusion (MalwareBazaar family -> verified family): "
        + "; ".join(f"{a}->{b} {n}" for (a, b), n in sorted(conf.items())))
    say("\nfirst_seen range per family (imported originals):")
    for f in FAMILIES:
        d = sorted(r["first_seen"] for r in imported if r["mb_family"] == f)
        if d:
            y26 = sum(x.startswith("2026") for x in d)
            say(f"  {f:8s} {d[0]} .. {d[-1]}  ({len(d)} samples, {y26} first seen in 2026)")

    # ---- information: the new locked files against the first import's, minus its ET_REL files
    if FIRST.is_dir():
        first, rel = {}, set()
        for p in FIRST.rglob("*.bin.locked"):
            raw = p.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            first[sha] = p
            b = parse_elf(raw)
            if b is not None and b.header.file_type == lief.ELF.Header.FILE_TYPE.REL:
                rel.add(sha)
            del b
        new = {hashlib.sha256((ROOT / r.path).read_bytes()).hexdigest() for r in rows if (ROOT / r.path).is_file()}
        base = set(first) - rel
        say(f"\nfirst import: {len(first)} distinct locked files, {len(rel)} ET_REL; "
            f"new import: {len(new)} distinct locked files")
        say(f"  new set == first set minus its ET_REL files: {new == base} "
            f"(only new: {len(new - base)}, only first: {len(base - new)})")
        for s in sorted(new - base)[:20]:
            say(f"    only new: {s}")
        for s in sorted(base - new)[:20]:
            say(f"    only first: {s} {first[s].relative_to(ROOT)}")
    else:
        say(f"\n(no {FIRST.relative_to(ROOT)} to compare with)")

    say("\nRESULT: " + ("all checks passed" if not failures else f"{len(failures)} check(s) FAILED: " + "; ".join(failures)))
    (RUN / "verify_manifest.out.txt").write_text("\n".join(LINES) + "\n", encoding="utf-8")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
