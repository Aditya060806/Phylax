"""Safety scan of what git commits in this repository (run record, item 1 of the 'improve' run).

Scans the git index (the staged files) by default, or the tree of each REV given, or with --paths
the named working-tree files. Never executes repository content: it starts `git` to list and read
blobs and starts nothing else. Values that look secret are never printed in full: only the first
4 characters and the length are shown, and searched needles are never shown at all.

BLOCK (exit 1):
  - binary corpus content: ELF, archive, packer, executable or array magic, or NUL bytes in a file
    that is not UTF-16 text (PowerShell 5.1 writes UTF-16 logs; those are text and allowed)
  - paths that belong to the sample corpus, caches, tools or local settings
  - a hex run of exactly 48 characters (the shape of a MalwareBazaar Auth-Key)
  - a credential-shaped assignment or token whose value looks real
  - the value of $MB_AUTH_KEY, or any comma-separated fragment in $SCAN_EXTRA_NEEDLES, if set
REVIEW (listed, exit 0): hex runs of 48+ characters that are not 64 (SHA-256) or 128 (SHA-512)
  long, and credential-shaped text whose value looks like a placeholder.

Usage:  python .agents/tasks/improve/commit_scan.py                # staged files
        python .agents/tasks/improve/commit_scan.py HEAD~1 HEAD    # committed trees
        python .agents/tasks/improve/commit_scan.py --paths FILE...
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

MAGIC = [
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"PK\x05\x06", "ZIP archive"),
    (b"\x1f\x8b", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"BZh", "bzip2"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"!<arch>\n", "ar archive (.deb/.a)"),
    (b"MZ", "PE/DOS executable"),
    (b"\x93NUMPY", "NumPy array"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\xca\xfe\xba\xbe", "Mach-O/Java class"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xce\xfa\xed\xfe", "Mach-O"),
]

BAD_PATH = re.compile(
    r"(?i)(^samples/(?!benign_src/[^/]+\.[ch]$)"
    r"|\.(elf|bin|locked|npz|npy|pkl|so(\.\d+)*|o|a|deb|ipk|apk|exe|dll|zip|7z|gz|xz|bz2|tar|upx|pyc)$"
    r"|(^|/)(quarantine|tools|\.cache|\.venv|\.scratch|\.downloads|\.pytest_cache|__pycache__)/"
    r"|^data/bazaar/|(^|/)\.claude/settings\.local\.json$)"
)

HEX_RUN = re.compile(r"[0-9A-Fa-f]{32,}")
VALUE = r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-.<>]{8,})"
CRED = [
    ("Auth-Key assignment", re.compile(r"(?i)auth[-_ ]?key" + VALUE)),
    ("key/secret/password/token assignment",
     re.compile(r"(?i)\b(?:api[-_]?key|apikey|access[-_]?key|secret[-_]?key|client[-_]?secret"
                r"|password|passwd|token)\b" + VALUE)),
    ("MB_AUTH_KEY assignment", re.compile(r"MB_AUTH_KEY\s*=\s*[\"']?([^\s\"';)]+)")),
    ("Authorization header", re.compile(r"(?i)authorization[\"']?\s*:\s*[\"']?(?:bearer|basic|token)\s+(\S{8,})")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----()")),
    ("AWS access key id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("sk- style API key", re.compile(r"\b(sk-(?:ant-)?[A-Za-z0-9_\-]{20,})")),
    ("Slack token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})")),
    ("credentials in URL", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@\"'<>]+:([^/\s@\"'<>]+)@")),
]
PLACEHOLDER = re.compile(r"(?i)<|>|\.\.\.|xxxx|your|example|placeholder|redacted|changeme|\$")


def git(*args: str, data: bytes = b"") -> bytes:
    # stdin is always given (empty by default): git waits on an inherited console stdin here.
    return subprocess.run(["git", "-C", str(ROOT), *args], input=data,
                          capture_output=True, check=True).stdout


def entries(revs: list[str]) -> list[tuple[str, str]]:
    """(path, blob sha) for the index, or for every blob in the given revs' trees."""
    out: dict[tuple[str, str], None] = {}
    if not revs:
        for rec in git("ls-files", "-s", "-z").split(b"\0"):
            if rec:
                meta, path = rec.split(b"\t", 1)
                out[(path.decode("utf-8"), meta.split()[1].decode())] = None
    for rev in revs:
        for rec in git("ls-tree", "-r", "-z", rev).split(b"\0"):
            if rec:
                meta, path = rec.split(b"\t", 1)
                _, kind, sha = meta.decode().split()
                if kind != "blob":
                    raise SystemExit(f"{rev}: {path.decode()} is a {kind}, not a file")
                out[(path.decode("utf-8"), sha)] = None
    return list(out)


def blobs(shas: list[str]) -> dict[str, bytes]:
    raw = git("cat-file", "--batch", data="".join(s + "\n" for s in shas).encode())
    got: dict[str, bytes] = {}
    pos = 0
    while pos < len(raw):
        nl = raw.index(b"\n", pos)
        sha, kind, size = raw[pos:nl].decode().split()
        start = nl + 1
        got[sha] = raw[start:start + int(size)]
        pos = start + int(size) + 1
    return got


def mask(value: str) -> str:
    return f"{value[:4]}... ({len(value)} chars)"


def as_text(data: bytes) -> tuple[str | None, str]:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace"), "utf-16"
    if b"\x00" in data:
        return None, "binary"
    return data.decode("utf-8", errors="replace"), "utf-8"


def looks_real(value: str) -> bool:
    if PLACEHOLDER.search(value):
        return False
    return len(value) >= 20 and any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def scan(items: list[tuple[str, bytes]], needles: list[tuple[str, str]]) -> int:
    block: list[str] = []
    review: list[str] = []
    notes: list[str] = []
    lengths: Counter[int] = Counter()
    encodings: Counter[str] = Counter()
    found_needles: Counter[str] = Counter()
    total = 0
    for path, data in items:
        total += len(data)
        if BAD_PATH.search(path):
            block.append(f"{path}: path belongs to the corpus, a cache, tools or local settings")
        for magic, what in MAGIC:
            if data.startswith(magic):
                block.append(f"{path}: starts with {what} magic")
        if data[:4] != b"\x7fELF" and b"\x7fELF" in data:
            block.append(f"{path}: contains an embedded ELF header")
        text, enc = as_text(data)
        encodings[enc] += 1
        if text is None:
            block.append(f"{path}: binary content (NUL bytes, not UTF-16 text)")
            text = data.decode("latin-1")
        elif enc == "utf-16":
            notes.append(f"{path}: UTF-16 text (PowerShell 5.1 redirect)")
        if len(data) > 1_000_000:
            notes.append(f"{path}: {len(data)} bytes")
        for m in HEX_RUN.finditer(text):
            n = len(m.group())
            lengths[n] += 1
            if n == 48:
                block.append(f"{path}: 48-hex string (Auth-Key shape) {mask(m.group())}")
            elif n > 48 and n not in (64, 128):
                review.append(f"{path}: hex run of unusual length {n} {mask(m.group())}")
        for what, rx in CRED:
            for m in rx.finditer(text):
                value = m.group(m.lastindex or 0) if m.lastindex else m.group()
                line = text.count("\n", 0, m.start()) + 1
                entry = f"{path}:{line}: {what}: {mask(value) if value else '(marker)'}"
                (block if (not value or looks_real(value)) else review).append(entry)
        lowered = text.lower()
        for label, needle in needles:
            if needle.lower() in lowered or needle.encode() in data:
                found_needles[label] += 1
                block.append(f"{path}: contains {label} (value not shown)")

    print(f"scanned {len(items)} files, {total} bytes; encodings {dict(sorted(encodings.items()))}")
    print("hex runs of 32+ characters by length: "
          + ", ".join(f"{n}: {c}" for n, c in sorted(lengths.items())))
    for label, _ in needles:
        print(f"{label}: {'FOUND in ' + str(found_needles[label]) + ' file(s)' if found_needles[label] else 'not found'}")
    if not needles:
        print("needles: none set (MB_AUTH_KEY and SCAN_EXTRA_NEEDLES are empty)")
    for title, rows in (("BLOCK", block), ("REVIEW", review), ("NOTE", notes)):
        print(f"{title}: {len(rows)}")
        for row in rows:
            print(f"  {row}")
    print("result:", "FAIL" if block else "PASS")
    return 1 if block else 0


def main(argv: list[str]) -> int:
    needles: list[tuple[str, str]] = []
    if os.environ.get("MB_AUTH_KEY"):
        needles.append(("the MB_AUTH_KEY value", os.environ["MB_AUTH_KEY"].strip()))
    for i, frag in enumerate(f for f in os.environ.get("SCAN_EXTRA_NEEDLES", "").split(",") if f.strip()):
        needles.append((f"extra needle #{i + 1}", frag.strip()))
    if argv[:1] == ["--paths"]:
        items = [(Path(p).resolve().relative_to(ROOT).as_posix(), Path(p).read_bytes()) for p in argv[1:]]
        print("source: working-tree files " + ", ".join(p for p, _ in items))
    else:
        found = entries(argv)
        data = blobs(sorted({sha for _, sha in found}))
        items = [(path, data[sha]) for path, sha in sorted(found)]
        print("source: " + (" ".join(argv) if argv else "git index (staged files)"))
    return scan(items, needles)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
