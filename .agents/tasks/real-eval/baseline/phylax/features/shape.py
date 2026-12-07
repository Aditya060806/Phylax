"""Shape: coarse structure of the code (entropy, control-flow density).

Only ratios over P-code ops are used, never ratios over native instructions,
because ops-per-instruction differs by chip and would leak the architecture.
"""
from __future__ import annotations

import math
from collections import Counter

FRACTIONS = ["CBRANCH", "BRANCH", "BRANCHIND", "CALL", "CALLIND", "RETURN", "LOAD", "STORE",
             "INT_XOR", "INT_MULT", "INT_DIV", "INT_LEFT", "INT_RIGHT", "INT_EQUAL", "INT_LESS"]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def names() -> list[str]:
    return ["shape.file_size_log", "shape.file_entropy", "shape.code_entropy", "shape.ops_log",
            "shape.functions_log"] + [f"shape.frac.{k}" for k in FRACTIONS]


def extract(raw: bytes, code: bytes, opcode_counts: dict[str, int]) -> list[float]:
    ops = sum(opcode_counts.values()) or 1
    return [
        math.log1p(len(raw)),
        entropy(raw),
        entropy(code),
        math.log1p(ops),
        math.log1p(opcode_counts.get("RETURN", 0)),
    ] + [opcode_counts.get(k, 0) / ops for k in FRACTIONS]
