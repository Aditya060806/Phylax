"""List the 30 malware files whose executable PT_LOAD runs past the end of the file (FEAT-002
parity, decision A). Run after the regenerated import. Bytes only; nothing is executed.

For each file: MalwareBazaar family, chip, packer and unpack outcome (from the new
import_log.csv), the header's p_offset and p_filesz of the executable PT_LOAD, the bytes the
file actually holds after p_offset, and the instructions lifted with the new bytes parse (used by
every later build) and with the old list parse (parity_feat30_probe.json, evidence only).
Writes RUN/parity_truncated_30.csv and prints a summary, including the overlap with failed unpacks.
"""
from __future__ import annotations

import csv
import json
import struct
import sys
from collections import Counter
from pathlib import Path

RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
sys.path.insert(0, str(ROOT))

FIELDS = ["sha256", "mb_family", "chip", "packed", "unpack", "failed_unpack", "file_size", "load_offset",
          "header_p_filesz", "bytes_present", "missing_bytes", "insn_lifted_bytes_parse", "insn_lifted_list_parse",
          "features_changed_by_parse", "group", "path"]


def exec_loads(raw: bytes) -> list[tuple[int, int, int]]:
    """(p_offset, p_filesz, p_vaddr) of every executable PT_LOAD, from the raw program headers."""
    is64, e = raw[4] == 2, (">" if raw[5] == 2 else "<")
    if is64:
        phoff, = struct.unpack_from(e + "Q", raw, 32)
        phentsize, phnum = struct.unpack_from(e + "HH", raw, 54)
    else:
        phoff, = struct.unpack_from(e + "I", raw, 28)
        phentsize, phnum = struct.unpack_from(e + "HH", raw, 42)
    out = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + phentsize > len(raw):
            break
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(e + "IIQQQQQQ", raw, o)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags, _ = struct.unpack_from(e + "8I", raw, o)
        if p_type == 1 and p_flags & 1:
            out.append((p_offset, p_filesz, p_vaddr))
    return out


def main() -> int:
    from phylax import dataset

    probe = json.loads((RUN / "parity_feat30_probe.json").read_text(encoding="utf-8"))
    rows = {r.sha256: r for r in dataset.read_manifest(ROOT / "data" / "manifest.csv") if r.label == "malicious"}
    with (ROOT / "samples" / "malicious" / "bazaar_elf" / "import_log.csv").open(newline="", encoding="utf-8") as f:
        log = {r["sha256"]: r for r in csv.DictReader(f)}
    out, problems = [], []
    for x in probe:
        sha = Path(x["path"]).name.split("__")[1].split(".")[0]
        row, lg = rows.get(sha), log.get(sha)
        if row is None or lg is None:
            problems.append(f"{sha}: not in the new manifest or import_log.csv")
            continue
        raw = (ROOT / row.path).read_bytes()
        (_, vaddr, old_size), = x["old"]["exec_sections"]
        (_, _, new_size), = x["new"]["exec_sections"]
        load = [ld for ld in exec_loads(raw) if ld[2] == vaddr and ld[1] == old_size]
        if len(load) != 1:
            problems.append(f"{sha}: executable PT_LOAD at {vaddr:#x} with p_filesz {old_size} not found")
            continue
        off, filesz, _ = load[0]
        present = max(0, min(filesz, len(raw) - off))
        if present != new_size:
            problems.append(f"{sha}: bytes present {present} != bytes-parse size {new_size}")
        out.append({"sha256": sha, "mb_family": lg["mb_family"], "chip": lg["chip"], "packed": lg["packed"],
                    "unpack": lg["unpack"], "failed_unpack": "yes" if lg["unpack"].startswith("failed") else "no",
                    "file_size": len(raw), "load_offset": off, "header_p_filesz": filesz, "bytes_present": present,
                    "missing_bytes": filesz - present, "insn_lifted_bytes_parse": x["stats_new"][0],
                    "insn_lifted_list_parse": x["stats_old"][0],
                    "features_changed_by_parse": "P-code features and lift statistics"
                    if set(x["arrays_differ"]) - {"stats"} else "lift statistics only",
                    "group": lg["group"], "path": row.path})
    out.sort(key=lambda r: (r["mb_family"], r["chip"], r["sha256"]))
    with (RUN / "parity_truncated_30.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(out)

    failed_all = [r for r in log.values() if r["status"] == "imported" and r["unpack"].startswith("failed")]
    overlap = [r for r in out if r["failed_unpack"] == "yes"]
    print(f"{len(out)} files listed -> {RUN / 'parity_truncated_30.csv'}")
    print("by family/chip/packer:", dict(sorted(Counter((r['mb_family'], r['chip'], r['packed']) for r in out).items())))
    print("features changed by the parse:", dict(Counter(r["features_changed_by_parse"] for r in out)))
    print(f"failed unpacks in the new import: {len(failed_all)}; of the 30, {len(overlap)} are failed unpacks "
          f"({dict(sorted(Counter(r['mb_family'] for r in overlap).items()))})")
    print("failed unpacks not among the 30:", sorted(f"{r['sha256'][:12]} {r['mb_family']} {r['chip']}"
                                                     for r in failed_all if r["sha256"] not in {o["sha256"] for o in out}))
    print("unpack outcomes of the 30:", dict(Counter(r["unpack"] for r in out)))
    print("instructions lifted (bytes parse): min", min(r["insn_lifted_bytes_parse"] for r in out),
          "max", max(r["insn_lifted_bytes_parse"] for r in out),
          "| zero with the list parse:", sum(r["insn_lifted_list_parse"] == 0 for r in out))
    print("bytes present / header p_filesz: min %.3f, max %.3f" % (
        min(r["bytes_present"] / r["header_p_filesz"] for r in out), max(r["bytes_present"] / r["header_p_filesz"] for r in out)))
    for p in problems:
        print("PROBLEM:", p)
    return 1 if problems or len(out) != 30 else 0


if __name__ == "__main__":
    sys.exit(main())
