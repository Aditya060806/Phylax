"""Reviewer helper (pass 3): compare baseline/ with the current tree, read-only.

Writes one unified diff per changed or added file into review3-diffs/, prints the
changed/added/removed lists, and compares each new diff with the pass-2 diff in
review-diffs/ so the iteration-2 edits stand out.
"""
from __future__ import annotations

import difflib
import hashlib
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
RUN = ROOT / ".agents" / "tasks" / "real-eval"
BASE = RUN / "baseline"
OUT = RUN / "review3-diffs"
PREV = RUN / "review-diffs"


def files(top: Path) -> dict[str, str]:
    out = {}
    for p in top.rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc"):
            out[p.relative_to(top).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def main() -> None:
    OUT.mkdir(exist_ok=True)
    b = files(BASE)
    cur = {}
    for sub in ["phylax", "scripts", "tests"]:
        for k, v in files(ROOT / sub).items():
            cur[sub + "/" + k] = v
    for f in ["README.md", "pyproject.toml"]:
        cur[f] = hashlib.sha256((ROOT / f).read_bytes()).hexdigest()
    changed = sorted(k for k in cur if k in b and cur[k] != b[k])
    added = sorted(k for k in cur if k not in b)
    removed = sorted(k for k in b if k not in cur)
    print("baseline files:", len(b), "current files:", len(cur))
    print("CHANGED:", *changed, sep="\n  ")
    print("ADDED:", *added, sep="\n  ")
    print("REMOVED:", *removed, sep="\n  ")
    for rel in changed + added:
        try:
            old = (BASE / rel).read_text(encoding="utf-8").splitlines(keepends=True) if (BASE / rel).exists() else []
            new = (ROOT / rel).read_text(encoding="utf-8").splitlines(keepends=True)
        except UnicodeDecodeError:
            print(f"  {rel}: binary, skipped")
            continue
        diff = "".join(difflib.unified_diff(old, new, "baseline/" + rel, "current/" + rel, n=3))
        name = rel.replace("/", "__") + ".diff"
        (OUT / name).write_text(diff, encoding="utf-8")
        plus = sum(1 for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++"))
        minus = sum(1 for l in diff.splitlines() if l.startswith("-") and not l.startswith("---"))
        prev = PREV / name
        if prev.exists():
            same = prev.read_text(encoding="utf-8") == diff
            note = "same as pass-2 diff" if same else "CHANGED since pass 2"
        else:
            note = "no pass-2 diff"
        print(f"  {rel}: +{plus} -{minus} ({note})")


if __name__ == "__main__":
    main()
