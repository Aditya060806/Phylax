"""Classify the fingerprint differences listed in parity_report.json (FEAT-002).

For each file: fingerprint it 3 times with the old list parse and 3 times with the new bytes
parse. A field that varies between runs of the SAME method is nondeterministic (it would differ
whatever the input form); a field that is stable within each method but differs between them
is caused by the parse change. Also names the exact sub-entries that differ. Bytes only.
Writes RUN/parity_diff_probe.json.
"""
from __future__ import annotations

import gc
import json
import sys
from pathlib import Path

RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

REPEAT = 3


def fp(parse, raw):
    from test_dataset import elf_fingerprint

    b = parse(raw)
    out = elf_fingerprint(b)
    del b
    gc.collect()
    return out


def where(a, b):
    """Indices (and attribute positions) where two lists differ, at most 5."""
    if not isinstance(a, list) or not isinstance(b, list):
        return [f"{a!r} != {b!r}"]
    out = []
    if len(a) != len(b):
        out.append(f"length {len(a)} != {len(b)}")
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            if isinstance(x, list) and isinstance(y, list):
                cols = [j for j, (u, v) in enumerate(zip(x, y)) if u != v]
                out.append(f"[{i}] cols {cols}: {[x[j] for j in cols]} != {[y[j] for j in cols]}"
                           [:300] + f" (entry {x[:2]})")
            else:
                out.append(f"[{i}] {x!r} != {y!r}"[:300])
        if len(out) >= 5:
            break
    return out


def main() -> int:
    import lief

    from phylax.ingest import parse_elf

    report = json.loads((RUN / "parity_report.json").read_text(encoding="utf-8"))
    differ = report["fingerprints"]["differ"]
    results = []
    for d in differ:
        p = ROOT / d["path"]
        raw = p.read_bytes()
        olds = [fp(lambda r: lief.ELF.parse(list(r)), raw) for _ in range(REPEAT)]
        news = [fp(parse_elf, raw) for _ in range(REPEAT)]
        fields = sorted(olds[0])
        res = {"path": d["path"], "size": len(raw), "fields": {}}
        for k in fields:
            old_stable = all(o[k] == olds[0][k] for o in olds)
            new_stable = all(n[k] == news[0][k] for n in news)
            same = olds[0][k] == news[0][k]
            if old_stable and new_stable and same:
                continue
            verdict = ("parse change" if old_stable and new_stable else "nondeterministic")
            res["fields"][k] = {"verdict": verdict, "old_stable": old_stable, "new_stable": new_stable,
                                "old_vs_new": where(olds[0][k], news[0][k]),
                                "old_run_to_run": [] if old_stable else where(olds[0][k], next(o[k] for o in olds if o[k] != olds[0][k])),
                                "new_run_to_run": [] if new_stable else where(news[0][k], next(n[k] for n in news if n[k] != news[0][k]))}
        results.append(res)
        print(d["path"], {k: v["verdict"] for k, v in res["fields"].items()}, flush=True)
    (RUN / "parity_diff_probe.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    n_change = sum(any(v["verdict"] == "parse change" for v in r["fields"].values()) for r in results)
    print(f"{len(results)} files; {n_change} with a field that is stable per method but differs between them")
    return 0


if __name__ == "__main__":
    sys.exit(main())
