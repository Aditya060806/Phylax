"""Reviewer helper: compare the pre-task baseline copy with the current tree (read-only)."""
from __future__ import annotations

import difflib
import hashlib
import sys
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
BASE = ROOT / ".agents" / "tasks" / "real-eval" / "baseline"


def files(top: Path) -> dict[str, str]:
    out = {}
    for p in top.rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc"):
            out[p.relative_to(top).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def main() -> None:
    b = files(BASE)
    cur = {}
    for sub in ["phylax", "scripts", "tests"]:
        for k, v in files(ROOT / sub).items():
            cur[sub + "/" + k] = v
    for f in ["README.md", "pyproject.toml"]:
        cur[f] = hashlib.sha256((ROOT / f).read_bytes()).hexdigest()
    if len(sys.argv) > 1 and sys.argv[1] == "--list":
        print("baseline top-level:", sorted({k.split("/")[0] for k in b}))
        print("CHANGED:")
        for k in sorted(k for k in cur if k in b and cur[k] != b[k]):
            print("  ", k)
        print("ADDED:")
        for k in sorted(k for k in cur if k not in b):
            print("  ", k)
        print("REMOVED:")
        for k in sorted(k for k in b if k not in cur):
            print("  ", k)
        return
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    rel = sys.argv[1]
    old = (BASE / rel).read_text(encoding="utf-8").splitlines(keepends=True) if (BASE / rel).exists() else []
    new = (ROOT / rel).read_text(encoding="utf-8").splitlines(keepends=True)
    diff = "".join(difflib.unified_diff(old, new, "baseline/" + rel, "current/" + rel, n=3))
    if out:
        out.write_text(diff, encoding="utf-8")
        print(f"{rel}: {len(diff.splitlines())} diff lines -> {out}")
    else:
        sys.stdout.write(diff)


if __name__ == "__main__":
    main()
