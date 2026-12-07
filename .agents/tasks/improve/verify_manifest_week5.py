"""Week-5 manifest check (read-only): the 516 malicious rows are unchanged and the
only benign changes are the documented ones. Exit 1 on any failed check.

Compares data/manifest.csv with
  * data/manifest.week4.bak.csv, the snapshot scripts/retire_upx531.py took before
    the UPX changes (it already holds FEAT-002's 117 new static rows), and
  * the week-4 manifest at git restore point 7f02106 (read with `git show`),
and checks that every manifest file is present with its sha256 (Defender check).
Allowed benign deltas against week 4: the 77 `upx-selfpacked` rows removed, and
rows added with source zig-musl-opensource, debian-static, prebuilt-static,
debian-ports-static or upx-mirror. Every other row must be byte-identical.
The same text is written, in UTF-8, to verify_manifest_week5.out.txt next to
this script. The week-4 checker (.agents/tasks/real-eval/verify_manifest.py)
is left untouched.
"""
from __future__ import annotations
import csv
import hashlib
import io
import subprocess
import sys
from collections import Counter
from pathlib import Path
RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
WEEK4_COMMIT = "7f02106"
N_MALICIOUS = 516
RETIRED_SOURCE = "upx-selfpacked"
N_RETIRED = 77
ADDED_SOURCES = ("zig-musl-opensource", "debian-static", "prebuilt-static", "debian-ports-static", "upx-mirror")
CHIPS = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64", "sh4", "m68k", "sparc"]
LINES: list[str] = []
def say(text: str = "") -> None:
    print(text, flush=True)
    LINES.append(text)
def parse(text: str) -> tuple[str, list[tuple[str, dict]]]:
    """(header line, [(raw line, row dict)]) keeping each data line's exact text."""
    lines = text.replace("\r\n", "\n").split("\n")
    header = lines[0]
    out = []
    for line in lines[1:]:
        if line:
            out.append((line, next(csv.DictReader(io.StringIO(header + "\n" + line + "\n")))))
    return header, out
def main() -> int:
    failures: list[str] = []
    def check(ok: bool, what: str, details=()) -> None:
        say(f"[{'ok' if ok else 'FAIL'}] {what}")
        if not ok:
            failures.append(what)
            for d in list(details)[:20]:
                say(f"       {d}")
    say("verify_manifest_week5: data/manifest.csv against data/manifest.week4.bak.csv "
        f"and the week-4 manifest at git {WEEK4_COMMIT}")
    cur_h, cur = parse((ROOT / "data" / "manifest.csv").read_text(encoding="utf-8"))
    bak_h, bak = parse((ROOT / "data" / "manifest.week4.bak.csv").read_text(encoding="utf-8"))
    git = subprocess.run(["git", "-C", str(ROOT), "show", f"{WEEK4_COMMIT}:data/manifest.csv"],
                         stdin=subprocess.DEVNULL, capture_output=True)
    check(git.returncode == 0, f"git show {WEEK4_COMMIT}:data/manifest.csv",
          [git.stderr.decode("utf-8", "replace").strip()])
    if git.returncode != 0:
        return 1
    w4_h, w4 = parse(git.stdout.decode("utf-8"))
    check(cur_h == bak_h == w4_h, "same CSV header in all three manifests")
    # ---- malicious rows
    mal = {name: [line for line, r in rows if r["label"] == "malicious"]
           for name, rows in (("now", cur), ("snapshot", bak), ("week 4", w4))}
    check(len(mal["now"]) == N_MALICIOUS, f"{N_MALICIOUS} malicious rows now ({len(mal['now'])})")
    check(mal["now"] == mal["snapshot"],
          "malicious rows byte-identical (and in the same order) to data/manifest.week4.bak.csv",
          sorted(set(mal["now"]) ^ set(mal["snapshot"])))
    check(mal["now"] == mal["week 4"], f"malicious rows byte-identical to git {WEEK4_COMMIT}",
          sorted(set(mal["now"]) ^ set(mal["week 4"])))
    # ---- benign deltas
    def deltas(old, new):
        o = {r["sha256"]: (line, r) for line, r in old}
        n = {r["sha256"]: (line, r) for line, r in new}
        removed = [o[s][1] for s in o if s not in n]
        added = [n[s][1] for s in n if s not in o]
        changed = [s for s in o if s in n and o[s][0] != n[s][0]]
        return removed, added, changed
    for name, old, allowed in (("data/manifest.week4.bak.csv", bak, ("upx-mirror",)),
                               (f"git {WEEK4_COMMIT}", w4, ADDED_SOURCES)):
        removed, added, changed = deltas(old, cur)
        say(f"\nagainst {name}: {len(removed)} rows removed, {len(added)} added, {len(changed)} changed")
        check(not changed, f"every kept row byte-identical to {name}", changed)
        check(len(removed) == N_RETIRED and all(r["source"] == RETIRED_SOURCE and r["label"] == "benign"
                                                and r["path"].startswith("samples/benign/upx/") for r in removed),
              f"removed rows are exactly the {N_RETIRED} benign {RETIRED_SOURCE} rows under samples/benign/upx/",
              [f"{r['source']} {r['label']} {r['path']}" for r in removed
               if r["source"] != RETIRED_SOURCE or r["label"] != "benign"])
        old_retired = sum(r["source"] == RETIRED_SOURCE for _, r in old)
        check(old_retired == N_RETIRED and not any(r["source"] == RETIRED_SOURCE for _, r in cur),
              f"no {RETIRED_SOURCE} row is left ({old_retired} in {name})")
        bad = [f"{r['label']} {r['source']} {r['path']}" for r in added
               if r["label"] != "benign" or r["source"] not in allowed]
        check(not bad, f"added rows are benign with source in {', '.join(allowed)}", bad)
        say("  added per source: " + ", ".join(f"{s} {n}" for s, n in sorted(Counter(r["source"] for r in added).items())))
    # ---- files
    bad_files = []
    dup = [s for s, n in Counter(r["sha256"] for _, r in cur).items() if n > 1]
    check(not dup, "no duplicate sha256 in data/manifest.csv", dup)
    for _, r in cur:
        p = ROOT / r["path"]
        if not p.is_file():
            bad_files.append(f"missing: {r['path']}")
        elif hashlib.sha256(p.read_bytes()).hexdigest() != r["sha256"]:
            bad_files.append(f"sha256 differs: {r['path']}")
    check(not bad_files, f"every manifest file present with its sha256 ({len(cur)} files)", bad_files)
    # ---- counts
    say("\nrows per source (week 4 -> snapshot -> now):")
    c4, cb, cn = (Counter((r["label"], r["source"]) for _, r in rows) for rows in (w4, bak, cur))
    for key in sorted(set(c4) | set(cb) | set(cn)):
        say(f"  {key[0]:9s} {key[1]:22s} {c4[key]:4d} -> {cb[key]:4d} -> {cn[key]:4d}")
    say(f"  {'total':32s} {len(w4):4d} -> {len(bak):4d} -> {len(cur):4d}")
    say("\nrows per chip now (benign / malicious; week-4 benign in brackets):")
    b4 = Counter(r["chip"] for _, r in w4 if r["label"] == "benign")
    bn = Counter((r["chip"], r["label"]) for _, r in cur)
    for ch in CHIPS + sorted({r["chip"] for _, r in cur} - set(CHIPS)):
        say(f"  {ch:8s} {bn[(ch, 'benign')]:4d} / {bn[(ch, 'malicious')]:4d}   ({b4[ch]})")
    say("\nRESULT: " + ("all checks passed" if not failures else f"{len(failures)} check(s) FAILED: " + "; ".join(failures)))
    (RUN / "verify_manifest_week5.out.txt").write_text("\n".join(LINES) + "\n", encoding="utf-8")
    return 0 if not failures else 1
if __name__ == "__main__":
    sys.exit(main())
