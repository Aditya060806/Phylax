"""Assemble the PHYLAX feature vector (and, separately, the raw-bytes baseline).

Layout of the PHYLAX vector:
    [ dense named features | P-code n-gram hash space | string-token hash space ]
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from scipy import sparse

from . import pcode_ngrams, raw_bytes, shape, strings_consts, syscalls


@dataclass
class FeatureConfig:
    pcode_dim: int = 65536
    string_dim: int = 4096
    raw_dim: int = 4096
    orders: tuple[int, ...] = (1, 2, 3)


def dense_names(cfg: FeatureConfig) -> list[str]:
    return syscalls.names() + strings_consts.names(cfg.string_dim) + shape.names()


def phylax_dim(cfg: FeatureConfig) -> int:
    return len(dense_names(cfg)) + cfg.pcode_dim + cfg.string_dim


def feature_name(i: int, cfg: FeatureConfig) -> str:
    dn = dense_names(cfg)
    if i < len(dn):
        return dn[i]
    i -= len(dn)
    if i < cfg.pcode_dim:
        return f"pcode#{i}"
    return f"string#{i - cfg.pcode_dim}"


def code_bytes(sample) -> bytes:
    return b"".join(bytes(sample.binary.get_content_from_virtual_address(v, n)) for _, v, n in sample.exec_sections)


def _row(dense: list[float], blocks: list[tuple[int, int, dict[int, float]]], dim: int):
    cols, vals = [], []
    for i, v in enumerate(dense):
        if v:
            cols.append(i)
            vals.append(v)
    for offset, _size, d in blocks:
        for k, v in d.items():
            cols.append(offset + k)
            vals.append(v)
    return sparse.csr_matrix((np.asarray(vals, dtype=np.float32), ([0] * len(cols), cols)), shape=(1, dim))


def code_file_ranges(sample, lifted) -> list[tuple[int, int]]:
    """The lifter's code ranges (virtual addresses) as sorted file-offset ranges."""
    out = []
    for lo, hi in lifted.code_ranges:
        try:
            a = sample.binary.virtual_address_to_offset(lo)
        except Exception:
            continue
        out.append((a, a + (hi - lo)))
    out.sort()
    return out


def extract(sample, lifted, cfg: FeatureConfig | None = None):
    """Return (phylax_row, raw_baseline_row) as 1xN sparse matrices."""
    cfg = cfg or FeatureConfig()
    code = code_bytes(sample)
    imports = {f.name for f in sample.binary.imported_functions if f.name}
    symbols = {s.name for s in sample.binary.symbols if s.name}
    s_dense, s_hash = strings_consts.extract(sample.raw, cfg.string_dim, exclude=symbols,
                                             code_ranges=code_file_ranges(sample, lifted))
    dense = syscalls.extract(lifted.syscalls, imports) + s_dense + shape.extract(
        sample.raw, code, lifted.opcode_counts
    )
    nd = len(dense)
    pc = pcode_ngrams.extract(lifted.tokens, cfg.pcode_dim, cfg.orders)
    phy = _row(dense, [(nd, cfg.pcode_dim, pc), (nd + cfg.pcode_dim, cfg.string_dim, s_hash)], phylax_dim(cfg))
    raw = _row([], [(0, cfg.raw_dim, raw_bytes.extract(sample.raw, code, cfg.raw_dim))], cfg.raw_dim)
    return phy, raw
