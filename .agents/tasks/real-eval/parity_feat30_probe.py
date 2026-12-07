"""Does the segment physical_size difference (30 malware files, parity_diff_probe.json) reach
PHYLAX's features? For each file and each parse method (old list, new bytes): ingest's
exec_sections, the code bytes features read, and a full in-process _featurize_one into a scratch
cache under RUN, compared array by array. Bytes only; nothing is executed. Writes
RUN/parity_feat30_probe.json.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
sys.path.insert(0, str(ROOT))

KEYS = ["pc", "pv", "rc", "rv", "stats"]


def main() -> int:
    import lief
    import numpy as np

    from phylax import dataset, ingest

    files = [ROOT / x["path"] for x in json.loads((RUN / "parity_diff_probe.json").read_text(encoding="utf-8"))]
    old_parse = lambda raw: lief.ELF.parse(list(raw))  # noqa: E731
    new_parse = ingest.parse_elf
    caches = {"old": RUN / "parity-feat30-old", "new": RUN / "parity-feat30-new"}
    for c in caches.values():
        if c.exists():
            sys.exit(f"{c} exists: move it away first")
    out = []
    for p in files:
        raw = p.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        rec = {"path": str(p.relative_to(ROOT)).replace("\\", "/"), "size": len(raw)}
        for name, parse in (("old", old_parse), ("new", new_parse)):
            ingest.parse_elf = parse
            try:
                s = ingest.ingest(p)
                code = b"".join(bytes(s.binary.get_content_from_virtual_address(v, n)) for _, v, n in s.exec_sections)
                rec[name] = {"exec_sections": s.exec_sections, "code_len": len(code),
                             "code_sha": hashlib.sha256(code).hexdigest()}
                _, err = dataset._featurize_one(str(p), sha, str(caches[name]), 400_000)
                rec[name]["featurize_error"] = err
            finally:
                ingest.parse_elf = new_parse
        a = caches["old"] / "features" / dataset.FEATURE_VERSION / f"{sha}.npz"
        b = caches["new"] / "features" / dataset.FEATURE_VERSION / f"{sha}.npz"
        if a.exists() and b.exists():
            with np.load(a) as za, np.load(b) as zb:
                rec["arrays_differ"] = [k for k in KEYS if za[k].dtype != zb[k].dtype or not np.array_equal(za[k], zb[k])]
                rec["stats_old"], rec["stats_new"] = za["stats"].tolist(), zb["stats"].tolist()
        else:
            rec["arrays_differ"] = ["missing output"]
        out.append(rec)
        print(rec["path"].split("/")[-1][:44], "exec", rec["old"]["exec_sections"], "->", rec["new"]["exec_sections"],
              "code", rec["old"]["code_len"], "->", rec["new"]["code_len"], "same code bytes:",
              rec["old"]["code_sha"] == rec["new"]["code_sha"], "arrays differ:", rec["arrays_differ"], flush=True)
    (RUN / "parity_feat30_probe.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    n = sum(bool(r["arrays_differ"]) for r in out)
    print(f"{len(out)} files; features differ for {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
