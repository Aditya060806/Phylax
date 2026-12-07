"""Parse/feature parity proof for FEAT-002 (plan.md item 11). Files are only read as bytes.

(1) ELF fingerprints (tests/test_dataset.py::elf_fingerprint, the fields of T7) from the old
    lief.ELF.parse(list(raw)) and the new phylax.ingest.parse_elf(raw), for every benign manifest
    path and every samples/malicious/bazaar_elf*/**/*.bin.locked (deduplicated by sha256):
    equal / differ / old-failed(<exc>) / new-failed(<exc>).
(2) dataset.featurize(benign rows, workers=2) with the new ingest into RUN/parity-cache, then
    np.array_equal (and dtype) on pc, pv, rc, rv and stats against .cache/features/v8/<sha>.npz.
(3) every mismatch is re-extracted in-process with parse_elf patched to the list form:
    old also differs = nondeterminism; old matches = parse change.
(4) the 486 benign .npz hashes rechecked against RUN/benign_npz_sha256.txt.

Writes RUN/parity_report.json. Exit 1 on: a fingerprint difference where both methods parsed,
a new-method failure, a feature mismatch caused (or not ruled out) by the parse change, a cache
hash change, or a sample file that went missing.
"""
from __future__ import annotations

import gc
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

KEYS = ["pc", "pv", "rc", "rv", "stats"]
PARITY_CACHE = RUN / "parity-cache"
RECHECK_CACHE = RUN / "parity-recheck"


def _list_parse(raw: bytes):
    import lief

    return lief.ELF.parse(list(raw))


def _fingerprint(parse, raw: bytes):
    """(fingerprint, None) or (None, error text)."""
    from test_dataset import elf_fingerprint

    try:
        b = parse(raw)
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"
    if b is None:
        return None, "parse returned None"
    try:
        return elf_fingerprint(b), None
    except Exception as e:
        return None, f"fingerprint {type(e).__name__}: {e}"


def _npz_diff(a_path: Path, b_path: Path) -> list[str]:
    """Names of the arrays that differ (value or dtype); [] when identical."""
    import numpy as np

    with np.load(a_path) as a, np.load(b_path) as b:
        if sorted(a.files) != sorted(b.files):
            return [f"keys {sorted(a.files)} != {sorted(b.files)}"]
        return [k for k in KEYS if a[k].dtype != b[k].dtype or not np.array_equal(a[k], b[k])]


def main() -> int:
    import numpy as np  # noqa: F401  (fail early if missing)
    from phylax import dataset, ingest
    from phylax.ingest import parse_elf

    t0 = time.time()
    if PARITY_CACHE.exists() or RECHECK_CACHE.exists():
        sys.exit(f"{PARITY_CACHE} or {RECHECK_CACHE} exists from an earlier run: move it away first")
    report: dict = {"started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    rows = dataset.read_manifest(ROOT / "data" / "manifest.csv")
    benign = [r for r in rows if r.label == "benign"]
    print(f"{len(benign)} benign manifest rows", flush=True)

    # (1) fingerprints, benign paths and every locked malware file (by sha256)
    files: dict[str, tuple[str, Path]] = {}
    missing = []
    for r in benign:
        p = ROOT / r.path
        if not p.exists():
            missing.append(r.path)
        files.setdefault(r.sha256, ("benign", p))
    locked = sorted(p for d in sorted((ROOT / "samples" / "malicious").glob("bazaar_elf*")) if d.is_dir()
                    for p in d.rglob("*.bin.locked"))
    n_locked = 0
    for p in locked:
        try:
            raw = p.read_bytes()
        except FileNotFoundError:
            missing.append(str(p.relative_to(ROOT)))
            continue
        n_locked += 1
        files.setdefault(hashlib.sha256(raw).hexdigest(), ("malware", p))
    print(f"fingerprints: {len(files)} distinct files ({sum(k == 'benign' for k, _ in files.values())} benign, "
          f"{sum(k == 'malware' for k, _ in files.values())} malware from {n_locked} locked files)", flush=True)
    status = Counter()
    differ, old_failed, new_failed, both_none = [], [], [], []
    for i, (sha, (kind, p)) in enumerate(sorted(files.items()), 1):
        try:
            raw = p.read_bytes()
        except FileNotFoundError:
            missing.append(str(p.relative_to(ROOT)))
            continue
        old_fp, old_err = _fingerprint(_list_parse, raw)
        gc.collect()
        new_fp, new_err = _fingerprint(parse_elf, raw)
        gc.collect()
        rel = str(p.relative_to(ROOT)).replace("\\", "/")
        if new_err and new_err == old_err == "parse returned None":
            status["both unparseable"] += 1
            both_none.append(rel)
        elif new_err:
            status["new-failed"] += 1
            new_failed.append({"path": rel, "new": new_err, "old": old_err})
        elif old_err:
            status["old-failed"] += 1
            old_failed.append({"path": rel, "old": old_err})
        elif old_fp == new_fp:
            status["equal"] += 1
        else:
            status["differ"] += 1
            differ.append({"path": rel, "fields": sorted(k for k in new_fp if new_fp[k] != old_fp[k])})
        if i % 100 == 0 or i == len(files):
            print(f"  fingerprints {i}/{len(files)}: {dict(status)}", flush=True)
    report["fingerprints"] = {"distinct_files": len(files), "locked_files_read": n_locked,
                              "counts": dict(status), "differ": differ, "old_failed": old_failed,
                              "new_failed": new_failed, "both_unparseable": both_none}

    # (2) benign features re-extracted with the new ingest, compared with the cache
    t1 = time.time()
    errors = dataset.featurize(benign, root=ROOT, cache=PARITY_CACHE, workers=2,
                               progress=lambda m: print(m, flush=True))
    ref_dir = ROOT / ".cache" / "features" / dataset.FEATURE_VERSION
    new_dir = PARITY_CACHE / "features" / dataset.FEATURE_VERSION
    identical, mismatch = 0, {}
    for r in benign:
        ref, new = ref_dir / f"{r.sha256}.npz", new_dir / f"{r.sha256}.npz"
        if not ref.exists():
            mismatch[r.sha256] = ["reference .npz missing"]
        elif not new.exists():
            mismatch[r.sha256] = [f"not extracted: {errors.get(r.sha256, '?')}"]
        else:
            d = _npz_diff(ref, new)
            if d:
                mismatch[r.sha256] = d
            else:
                identical += 1
    print(f"features: {identical}/{len(benign)} identical, {len(mismatch)} mismatched, "
          f"{len(errors)} extraction errors ({time.time() - t1:.0f} s)", flush=True)

    # (3) classify every mismatch with the old (list) parse, in-process
    classified = {}
    by_sha = {r.sha256: r for r in benign}
    saved = ingest.parse_elf
    for sha, what in sorted(mismatch.items()):
        r = by_sha[sha]
        ingest.parse_elf = _list_parse
        try:
            _, err = dataset._featurize_one(str(ROOT / r.path), sha, str(RECHECK_CACHE), 400_000)
        finally:
            ingest.parse_elf = saved
        old = RECHECK_CACHE / "features" / dataset.FEATURE_VERSION / f"{sha}.npz"
        ref = ref_dir / f"{sha}.npz"
        if err or not old.exists() or not ref.exists():
            verdict = f"unclassified (old-method extraction: {err or 'no output'})"
        elif _npz_diff(ref, old):
            verdict = "nondeterminism (the old list parse also differs from the cache)"
        else:
            verdict = "parse change (the old list parse matches the cache)"
        classified[sha] = {"path": r.path, "differs": what, "verdict": verdict}
        print(f"  {sha} {r.path}: {what} -> {verdict}", flush=True)
    report["features"] = {"benign_rows": len(benign), "identical": identical, "mismatched": len(mismatch),
                          "extraction_errors": errors, "classified": classified,
                          "seconds": round(time.time() - t1)}

    # (4) the cached benign .npz files are unchanged
    listed, unchanged, changed = 0, 0, []
    for line in (RUN / "benign_npz_sha256.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        h, name = line.split()
        listed += 1
        p = ref_dir / name
        if p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() == h.lower():
            unchanged += 1
        else:
            changed.append(name)
    report["cache_hashes"] = {"listed": listed, "unchanged": unchanged, "changed_or_missing": changed}
    print(f"cache hashes: {unchanged}/{listed} unchanged", flush=True)

    report["missing_sample_files"] = sorted(set(missing))
    failures = []
    if differ:
        failures.append(f"{len(differ)} fingerprint difference(s) where both methods parsed")
    if new_failed:
        failures.append(f"{len(new_failed)} new-method failure(s)")
    bad = [s for s, c in classified.items() if not c["verdict"].startswith("nondeterminism")]
    if bad:
        failures.append(f"{len(bad)} feature mismatch(es) caused by, or not separable from, the parse change")
    if changed or listed != len(benign):
        failures.append(f"{len(changed)} cache hash change(s); {listed} listed for {len(benign)} benign rows")
    if missing:
        failures.append(f"{len(set(missing))} sample file(s) missing")
    report["failures"] = failures
    report["ok"] = not failures
    report["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    report["seconds"] = round(time.time() - t0)
    (RUN / "parity_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("OK" if not failures else "FAILED: " + "; ".join(failures), flush=True)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
