"""Build the static scan result for one ingested + lifted sample.

Shared by the CLI (`phylax scan`) and the scripts/ unpack-then-scan wrapper so
both emit the same JSON shape. Reads bytes only; starts no process.
"""
from __future__ import annotations

from collections import Counter

from .features import code_file_ranges, strings_consts
from .packing import detect


def scan_sample(sample, lifted) -> dict:
    symbols = {x.name for x in sample.binary.symbols if x.name}
    ss = strings_consts.strings(sample.raw, symbols, code_file_ranges(sample, lifted))
    evidence = {k: sum(1 for x in ss if p.search(x)) for k, p in strings_consts.PATTERNS.items()}
    return {
        "sha256": sample.sha256,
        "chip": sample.arch.name,
        "bits": sample.bits,
        "endian": "big" if sample.big_endian else "little",
        "static": sample.static,
        "stripped": sample.stripped,
        "packer": detect(sample.raw).packer,
        "instructions": lifted.n_insn,
        "pcode_ops": lifted.n_ops,
        "syscalls": dict(Counter(lifted.syscalls).most_common()),
        "unresolved_syscall_sites": lifted.unknown_syscall_sites,
        "string_evidence": {k: v for k, v in evidence.items() if v},
        # Deliberately no verdict: there is no saved model and no pre-registered
        # threshold to apply to a single file, so scan reports evidence only.
        "verdict": None,
    }
