"""BASELINE ONLY: the raw-bytes detector PHYLAX is compared against.

Byte histograms and byte 2-grams are what many ML malware detectors use.
They mostly encode the chip's instruction set, which is why they fail on
chips missing from training. Never mixed into the PHYLAX feature vector.
"""
from __future__ import annotations

from collections import Counter

import numpy as np


def extract(raw: bytes, code: bytes, dim: int) -> dict[int, float]:
    out: dict[int, float] = {}
    hist = np.bincount(np.frombuffer(raw, dtype=np.uint8), minlength=256) / max(len(raw), 1)
    for i, v in enumerate(hist):
        if v:
            out[i] = float(v)
    if len(code) > 1:
        arr = np.frombuffer(code, dtype=np.uint8).astype(np.uint32)
        grams = (arr[:-1] << 8) | arr[1:]
        c = Counter((grams % (dim - 256)).tolist())
        total = len(grams)
        for k, v in c.items():
            out[256 + k] = v / total
    return out
