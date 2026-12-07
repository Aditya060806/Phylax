"""Strings and constants: what the program carries with it.

Readable strings are identical on every chip, which makes them strong
chip-neutral evidence. Anything that reveals the chip itself (toolchain
banners, section names, arch words) is filtered out so the model cannot
learn the chip from strings either.
"""
from __future__ import annotations

import bisect
import math
import re
from collections import Counter

from .hashing import h, hashed_tf

_STR = re.compile(rb"[\x20-\x7e]{4,}")
_TOKEN = re.compile(r"[a-z0-9_/.\-]{3,}")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Words that would leak the architecture (leakage guard).
ARCH_WORDS = re.compile(
    r"arm|aarch|mips|mipsel|ppc|powerpc|x86|i[3-6]86|amd64|sh4|superh|m68k|sparc|eabi|armv\d|gcc|glibc|uclibc|musl|ld-linux|ld\.so",
    re.I,
)

PATTERNS: dict[str, re.Pattern] = {
    "proc_fs":      re.compile(r"/proc/", re.I),
    "dev_node":     re.compile(r"/dev/", re.I),
    "watchdog":     re.compile(r"watchdog", re.I),
    "busybox":      re.compile(r"busybox", re.I),
    "shell":        re.compile(r"/bin/sh|sh -c", re.I),
    "downloader":   re.compile(r"\b(wget|tftp|curl|ftpget)\b", re.I),
    "perm_change":  re.compile(r"chmod\s+[0-7]{3}|chmod \+x", re.I),
    "telnet":       re.compile(r"telnet|:23\b", re.I),
    "http_verb":    re.compile(r"^(GET|POST|HEAD) /", re.I),
    "user_agent":   re.compile(r"user-agent|mozilla/", re.I),
    "tmp_path":     re.compile(r"/tmp/|/var/run/", re.I),
    "login_prompt": re.compile(r"login|password|passwd|enable", re.I),
    "kill_cmd":     re.compile(r"\bkill(all)?\b|pkill", re.I),
}


def names(dim: int) -> list[str]:
    return [f"str.{k}" for k in PATTERNS] + ["str.ipv4", "str.count_log", "str.mean_len", "str.printable_frac"]


def strings(raw: bytes, exclude: set[str] | frozenset = frozenset(),
            code_ranges: list[tuple[int, int]] | None = None) -> list[str]:
    """Printable strings, minus chip-revealing ones and symbol names.

    Symbol names (imports, exports, debug symbols) are excluded because they
    exist in dynamic or unstripped programs but not in stripped static ones,
    which would let the model learn linkage instead of behaviour.

    `code_ranges` are file-offset ranges the lifter decoded as code. Printable
    runs inside them are machine code that happens to be ASCII (x86-64's
    function prologue reads "AWAVAUATUSH"): a chip fingerprint, not a string.
    """
    starts = [a for a, _ in code_ranges] if code_ranges else []
    out = []
    for m in _STR.finditer(raw):
        if starts:
            i = bisect.bisect_right(starts, m.start()) - 1
            if i >= 0 and m.start() < code_ranges[i][1]:
                continue
        s = m.group().decode("ascii")
        if s.startswith(".") or s in exclude or ARCH_WORDS.search(s):
            continue
        out.append(s)
    return out


def extract(raw: bytes, dim: int, exclude: set[str] | frozenset = frozenset(),
            code_ranges: list[tuple[int, int]] | None = None) -> tuple[list[float], dict[int, float]]:
    ss = strings(raw, exclude, code_ranges)
    dense = [float(sum(1 for s in ss if p.search(s))) for p in PATTERNS.values()]
    dense = [math.log1p(x) for x in dense]
    printable = sum(len(s) for s in ss)
    dense += [
        math.log1p(sum(1 for s in ss if _IPV4.search(s))),
        math.log1p(len(ss)),
        printable / len(ss) if ss else 0.0,
        printable / len(raw) if raw else 0.0,
    ]
    toks = (t for s in ss for t in _TOKEN.findall(s.lower()))
    return dense, hashed_tf(toks, dim, prefix="s:")


def tokens_by_bucket(sample, lifted, dim: int, prefix: str = "s:") -> dict[int, Counter]:
    """Read-only inverse of the string-token hash for one file: which of the
    file's own tokens land in each bucket, with their counts.

    Reproduces exactly the strings and tokens features.extract() hashes (symbol
    names excluded, lifted code ranges skipped), so a reported string#<bucket>
    column can be named by the real text behind it. Changes no feature."""
    from . import code_file_ranges  # deferred: the package imports this module

    symbols = {s.name for s in sample.binary.symbols if s.name}
    ss = strings(sample.raw, exclude=symbols, code_ranges=code_file_ranges(sample, lifted))
    out: dict[int, Counter] = {}
    for s in ss:
        for t in _TOKEN.findall(s.lower()):
            out.setdefault(h(prefix + t, dim), Counter())[t] += 1
    return out
