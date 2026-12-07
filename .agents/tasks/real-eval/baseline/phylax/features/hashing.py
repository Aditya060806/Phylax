"""Stable feature hashing (crc32, so results are identical across runs and machines)."""
from __future__ import annotations

import zlib
from collections import Counter


def h(key: str, dim: int) -> int:
    return zlib.crc32(key.encode("utf-8", "replace")) % dim


def hashed_tf(keys, dim: int, prefix: str = "") -> dict[int, float]:
    """Hash keys into `dim` buckets as relative frequencies (sum to 1)."""
    counts = Counter(h(prefix + k, dim) for k in keys)
    total = sum(counts.values()) or 1
    return {i: c / total for i, c in counts.items()}
