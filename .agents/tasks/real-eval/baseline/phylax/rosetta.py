"""Rosetta: line up the same function compiled for different chips.

Used by the demo screen and by the overlap gate: native bytes and assembly
look unrelated across chips, normalised P-code converges.
"""
from __future__ import annotations

from collections import Counter

import numpy as np

from .lift import context, lift_function
from .features import pcode_ngrams


def functions(sample, min_size: int = 24) -> dict[str, tuple[int, int]]:
    out = {}
    for s in sample.binary.symtab_symbols:
        if s.size >= min_size and s.type == s.TYPE.FUNC and s.name:
            out[s.name] = (s.value & ~1, s.size)
    return out


def native(sample, name: str) -> list[str]:
    addr, size = functions(sample, 1)[name]
    data = bytes(sample.binary.get_content_from_virtual_address(addr, size))
    dx = context(sample.arch.language).disassemble(data, addr)
    return [f"{i.mnem} {i.body}".strip() for i in dx.instructions]


def view(samples: dict, name: str) -> dict:
    """Side-by-side data for one function across several chips."""
    out = {}
    for arch, s in samples.items():
        lifted = lift_function(s, name)
        out[arch] = {
            "native": native(s, name),
            "pcode": [t for t in lifted.tokens if t != "|"],
            "bytes": len(bytes(s.binary.get_content_from_virtual_address(*functions(s, 1)[name]))),
        }
    return out


# ------------------------------------------------------------ representations
def vec_raw(sample, name: str) -> Counter:
    addr, size = functions(sample, 1)[name]
    b = bytes(sample.binary.get_content_from_virtual_address(addr, size))
    return Counter(b[i:i + 2] for i in range(len(b) - 1))


def vec_opcodes(sample, name: str) -> Counter:
    return Counter(t.split("(")[0] for t in lift_function(sample, name).tokens if t != "|")


def vec_phylax(sample, name: str) -> Counter:
    return Counter(pcode_ngrams.ngrams(lift_function(sample, name).tokens, (1, 2, 3)))


def cosine(a: Counter, b: Counter) -> float:
    dot = sum(v * b.get(k, 0) for k, v in a.items())
    na = np.sqrt(sum(v * v for v in a.values()))
    nb = np.sqrt(sum(v * v for v in b.values()))
    return float(dot / (na * nb)) if na and nb else 0.0
