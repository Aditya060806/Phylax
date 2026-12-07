"""PHYLAX command line.

  phylax scan FILE            static scan: chip, hash, syscalls, string evidence
  phylax rosetta FUNC         same function side by side across chips
  phylax gate                 week-1 overlap experiment
  phylax manifest add DIR     add every ELF program under DIR to data/manifest.csv
  phylax manifest refresh     fill in new manifest columns (packer) for older rows
  phylax build                extract (and cache) features for the whole manifest
  phylax stats                corpus table: chips x labels x linkage
  phylax eval                 run the evaluation harness (writes reports/eval.md)

Nothing here executes the file being analysed.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from . import scan
from .ingest import ingest
from .lift import lift_sample

ROOT = Path(__file__).resolve().parents[1]
DEMO_ARCHS = ["arm", "mips", "x86"]


def cmd_scan(args) -> int:
    s = ingest(args.file, qdir=ROOT / "quarantine" if args.quarantine else None)
    r = lift_sample(s)
    print(json.dumps(scan.scan_sample(s, r), indent=2))
    return 0


def cmd_rosetta(args) -> int:
    from . import rosetta
    samples = {a: ingest(ROOT / f"samples/benign_bin/{args.program}-{a}.elf") for a in args.archs}
    v = rosetta.view(samples, args.function)
    width = 34
    print("".join(f"{a + f' ({d['bytes']} bytes)':<{width}}" for a, d in v.items()))
    print("-" * width * len(v))
    for i in range(max(len(d["native"]) for d in v.values())):
        print("".join(f"{(d['native'][i] if i < len(d['native']) else ''):<{width}.{width - 2}}" for d in v.values()))
    print("\nP-code (normalised):")
    for a, d in v.items():
        print(f"  {a:8s} {' '.join(d['pcode'][:14])} ...")
    return 0


def cmd_gate(args) -> int:
    sys.path.insert(0, str(ROOT / "scripts"))
    import overlap_gate
    overlap_gate.main(args.program)
    return 0


MANIFEST = ROOT / "data" / "manifest.csv"


def cmd_manifest_add(args) -> int:
    from . import dataset
    rows, skipped = dataset.scan_dir(args.dir, args.label, args.source, root=ROOT,
                                     family=args.family, approval_ref=args.approval_ref)
    merged, added = dataset.merge(dataset.read_manifest(MANIFEST), rows)
    dataset.write_manifest(MANIFEST, merged)
    print(f"{len(rows)} programs found, {added} new (duplicates by sha256 skipped), {len(skipped)} other files skipped")
    packed = Counter(r.packed for r in rows if r.packed != "none")
    if packed:
        print("  packed: " + ", ".join(f"{k} {v}" for k, v in packed.items()))
    for reason in skipped[:10]:
        print(f"  skipped {reason}")
    if len(skipped) > 10:
        print(f"  ... and {len(skipped) - 10} more")
    return 0


def cmd_manifest_refresh(args) -> int:
    from . import dataset
    rows = dataset.read_manifest(MANIFEST)
    n = dataset.refresh(rows, root=ROOT)
    dataset.write_manifest(MANIFEST, rows)
    print(f"{n} rows updated; packed: {dict(Counter(r.packed for r in rows))}")
    return 0


def cmd_build(args) -> int:
    from . import dataset
    rows = dataset.read_manifest(MANIFEST)
    print(f"{len(rows)} files in manifest")
    errors = dataset.featurize(rows, root=ROOT, cache=ROOT / ".cache", workers=args.workers)
    for sha, err in list(errors.items())[:10]:
        print(f"  failed {sha[:12]}: {err}")
    Xp, Xr, kept = dataset.load_matrices(rows, cache=ROOT / ".cache")
    print(f"PHYLAX matrix {Xp.shape} ({Xp.nnz} non-zeros), raw baseline {Xr.shape}; {len(errors)} failures")
    return 0


def cmd_stats(args) -> int:
    from . import dataset
    print(dataset.summary(dataset.read_manifest(MANIFEST)))
    return 0


def cmd_eval(args) -> int:
    from . import dataset, evaluation
    rows = dataset.read_manifest(MANIFEST)
    Xp, Xr, kept = dataset.load_matrices(rows, cache=ROOT / ".cache")
    if len(kept) < len(rows):
        print(f"warning: {len(rows) - len(kept)} manifest rows have no cached features; "
              "run `phylax build` first")
    summary = evaluation.run_harness(kept, Xp, Xr, out_path=Path(args.report), seed=args.seed)
    print(summary)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="phylax", description="Cross-architecture IoT malware detection (static only).")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="statically scan one ELF file")
    s.add_argument("file")
    s.add_argument("--no-quarantine", dest="quarantine", action="store_false")
    s.set_defaults(fn=cmd_scan)
    r = sub.add_parser("rosetta", help="show one function across chips")
    r.add_argument("function", nargs="?", default="djb2_hash")
    r.add_argument("--program", default="rosetta")
    r.add_argument("--archs", nargs="+", default=DEMO_ARCHS)
    r.set_defaults(fn=cmd_rosetta)
    g = sub.add_parser("gate", help="run the cross-chip overlap experiment")
    g.add_argument("--program", default="syscall_probe")
    g.set_defaults(fn=cmd_gate)
    m = sub.add_parser("manifest", help="manage data/manifest.csv")
    msub = m.add_subparsers(dest="mcmd", required=True)
    ma = msub.add_parser("add", help="add every ELF program under a folder")
    ma.add_argument("dir")
    ma.add_argument("--label", required=True, choices=["benign", "malicious"])
    ma.add_argument("--source", required=True, help="where the files came from, e.g. openwrt-23.05.5")
    ma.add_argument("--family", default="", help="malware family, e.g. mirai (malicious only)")
    ma.add_argument("--approval-ref", default="", help="organiser approval covering these files (required for malicious)")
    ma.set_defaults(fn=cmd_manifest_add)
    mr = msub.add_parser("refresh", help="fill in packer detection for rows that predate it")
    mr.set_defaults(fn=cmd_manifest_refresh)
    b = sub.add_parser("build", help="extract features for the whole manifest (cached)")
    b.add_argument("--workers", type=int, default=None)
    b.set_defaults(fn=cmd_build)
    st = sub.add_parser("stats", help="corpus table")
    st.set_defaults(fn=cmd_stats)
    e = sub.add_parser("eval", help="run the evaluation harness over the manifest")
    e.add_argument("--report", default=str(ROOT / "reports" / "eval.md"))
    e.add_argument("--config", default=str(ROOT / "configs" / "default.yaml"))
    e.add_argument("--seed", type=int, default=1337)
    e.set_defaults(fn=cmd_eval)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
