"""P-code operation n-grams: how the code computes, independent of the chip.

Tokens come from lift.normalise (register names, temporaries and addresses
already removed). n-grams never cross a control-flow boundary ("|").
"""
from __future__ import annotations

from .hashing import hashed_tf


def blocks(tokens: list[str]):
    cur: list[str] = []
    for t in tokens:
        if t == "|":
            if cur:
                yield cur
            cur = []
        else:
            cur.append(t)
    if cur:
        yield cur


def ngrams(tokens: list[str], orders=(1, 2, 3)):
    for blk in blocks(tokens):
        for n in orders:
            for i in range(len(blk) - n + 1):
                yield " ".join(blk[i:i + n])


def extract(tokens: list[str], dim: int, orders=(1, 2, 3)) -> dict[int, float]:
    out: dict[int, float] = {}
    for n in orders:  # each order gets equal weight
        for k, v in hashed_tf(ngrams(tokens, (n,)), dim, prefix=f"{n}:").items():
            out[k] = out.get(k, 0.0) + v / len(orders)
    return out
