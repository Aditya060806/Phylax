"""Dataset: the manifest (single source of truth) and the feature matrices.

manifest.csv has one row per unique file (by sha256):
    sha256, path, chip, label, source, package, linkage, stripped, size,
    family, packed, endian, collected, approval_ref

  family        malware family (mirai, gafgyt, mozi, tsunami, ...); empty for benign
  packed        none | upx | upx-tampered | unknown  (phylax.packing.detect)
  endian        big | little
  collected     date the file entered the corpus (YYYY-MM-DD)
  approval_ref  organiser approval that covers this file; required for malicious rows
  first_seen    when the sample first appeared in the wild (YYYY-MM-DD; malware only),
                used by the train-old/test-new evaluation

Features are cached per file under .cache/features/<version>/<sha256>.npz, so
rebuilding after adding samples only processes the new files.
"""
from __future__ import annotations

import csv
import os
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
from scipy import sparse

from . import features
from .ingest import ingest
from .lift import lift_sample

FEATURE_VERSION = "v8"  # bump when feature extraction changes, to invalidate the cache
MODE_CHECK = [f"{k}_{v}" for k in ("call", "sym") for v in ("agree", "disagree", "unlifted")]
FIELDS = ["sha256", "path", "chip", "label", "source", "package", "linkage", "stripped", "size",
          "family", "packed", "endian", "collected", "approval_ref", "first_seen"]
BIG_ENDIAN_CHIPS = {"mips", "ppc", "armeb", "sh4eb", "m68k", "sparc"}
LABELS = {"benign", "malicious"}
DF_1_PIE = 0x08000000  # DT_FLAGS_1 bit the linker sets on position-independent executables
NOT_ELF = "not an ELF file"


@dataclass
class Row:
    sha256: str
    path: str
    chip: str
    label: str
    source: str
    package: str
    linkage: str
    stripped: bool
    size: int
    family: str = ""
    packed: str = ""
    endian: str = ""
    collected: str = ""
    approval_ref: str = ""
    first_seen: str = ""


# ----------------------------------------------------------------- manifest
def read_manifest(path: str | os.PathLike) -> list[Row]:
    path = Path(path)
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as f:
        rows = []
        for r in csv.DictReader(f):  # manifests written before a column existed get its default
            r = {k: v for k, v in r.items() if k in FIELDS}
            row = Row(**{**r, "stripped": r["stripped"] == "True", "size": int(r["size"])})
            if not row.endian:
                row.endian = "big" if row.chip in BIG_ENDIAN_CHIPS else "little"
            rows.append(row)
        return rows


def write_manifest(path: str | os.PathLike, rows: list[Row]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = sorted(rows, key=lambda r: (r.label, r.chip, r.package, r.path))
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow(asdict(r))


def non_program_reason(binary) -> str | None:
    """Why a parsed ELF file is not a program, or None when it is one.

    Programs are static executables (ELF type EXEC), anything with a loader
    (PT_INTERP), and static-PIE: ELF type DYN without a loader that the linker
    marked DF_1_PIE, or that has no PT_DYNAMIC segment and a non-zero entry point
    (UPX-packed static-PIE look like that). A shared library is also ELF type DYN
    without a loader, but it carries PT_DYNAMIC (it cannot be loaded without one)
    and no DF_1_PIE, so it is rejected, as are relocatable objects and core dumps."""
    import lief

    file_type = binary.header.file_type
    types = lief.ELF.Header.FILE_TYPE
    if file_type == types.EXEC or binary.has_interpreter:
        return None
    if file_type == types.DYN:
        flags_1 = binary.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)
        if flags_1 is not None and flags_1.value & DF_1_PIE:
            return None
        if not binary.has(lief.ELF.Segment.TYPE.DYNAMIC) and binary.entrypoint != 0:
            return None
        return "shared library"
    if file_type == types.REL:
        return "relocatable object (ELF type REL), not a program"
    return f"not a program (ELF type {file_type.name})"


def is_executable(sample) -> bool:
    """Programs only (static executables, static-PIE, programs with a loader), not shared libraries."""
    return non_program_reason(sample.binary) is None


def _package(p: Path) -> str:
    """Grouping key: the part before "__" (or the stem), without a .elf suffix, so a
    packed copy (name__upx) and its original always share a package."""
    base = p.name.split("__")[0] if "__" in p.name else p.stem
    return base[:-4] if base.endswith(".elf") else base


def _check_label(label: str, approval_ref: str) -> None:
    if label not in LABELS:
        raise ValueError(f"label must be one of {LABELS}")
    if label == "malicious" and not approval_ref.strip():
        raise ValueError("malicious samples need --approval-ref (the organiser approval covering them)")


def row_from_file(p: str | os.PathLike, label: str, source: str, root: str | os.PathLike = ".",
                  family: str = "", approval_ref: str = "", collected: str = "") -> tuple[Row | None, str | None]:
    """The manifest row for one file: (row, None), or (None, reason) when it is not
    an ELF program. The reason is NOT_ELF for a file without the ELF magic, the
    error text when the file cannot be read or ingested, else non_program_reason().

    Malicious files must name the organiser approval that covers them; `collected`
    defaults to today."""
    _check_label(label, approval_ref)
    from datetime import date

    from .packing import detect
    p = Path(p)
    try:
        with p.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                return None, NOT_ELF
        s = ingest(p)
    except Exception as e:  # unsupported chip, corrupt header, ...
        return None, str(e)
    reason = non_program_reason(s.binary)
    if reason is not None:
        return None, reason
    return Row(
        sha256=s.sha256,
        path=os.path.relpath(p, root).replace("\\", "/"),
        chip=s.arch.name,
        label=label,
        source=source,
        package=_package(p),
        linkage="static" if s.static else "dynamic",
        stripped=s.stripped,
        size=s.size,
        family=family.strip().lower(),
        packed=detect(s.raw).packer,
        endian="big" if s.big_endian else "little",
        collected=collected or date.today().isoformat(),
        approval_ref=approval_ref.strip(),
    ), None


def scan_dir(directory: str | os.PathLike, label: str, source: str, root: str | os.PathLike = ".",
             family: str = "", approval_ref: str = "") -> tuple[list[Row], list[str]]:
    """Ingest every ELF program under `directory`. Returns (rows, skipped reasons).

    Malicious files must name the organiser approval that covers them."""
    _check_label(label, approval_ref)
    from datetime import date

    today = date.today().isoformat()
    rows, skipped = [], []
    for p in sorted(Path(directory).rglob("*")):
        if not p.is_file():
            continue
        row, reason = row_from_file(p, label, source, root=root, family=family,
                                    approval_ref=approval_ref, collected=today)
        if row is not None:
            rows.append(row)
        elif reason != NOT_ELF:
            skipped.append(f"{p.name}: {reason}")
    return rows, skipped


def refresh(rows: list[Row], root: str | os.PathLike = ".") -> int:
    """Fill in `packed` (and `endian`) for rows that predate those columns. Returns rows changed."""
    from .packing import detect
    changed = 0
    for r in rows:
        if r.packed:
            continue
        p = Path(root) / r.path
        if p.exists():
            r.packed = detect(p.read_bytes()).packer
            changed += 1
    return changed


def merge(existing: list[Row], new: list[Row]) -> tuple[list[Row], int]:
    """Add rows whose sha256 is not yet in the manifest. Returns (rows, added)."""
    seen = {r.sha256 for r in existing}
    added = [r for r in new if r.sha256 not in seen and not seen.add(r.sha256)]
    return existing + added, len(added)


# ----------------------------------------------------------------- features
def _cache_path(cache: Path, sha: str) -> Path:
    return cache / "features" / FEATURE_VERSION / f"{sha}.npz"


def _featurize_one(path: str, sha: str, cache: str, max_insn: int) -> tuple[str, str | None]:
    out = _cache_path(Path(cache), sha)
    if out.exists():
        return sha, None
    try:
        s = ingest(path)
        lifted = lift_sample(s, max_insn=max_insn)
        phy, raw = features.extract(s, lifted)
    except Exception as e:
        return sha, f"{type(e).__name__}: {e}"
    out.parent.mkdir(parents=True, exist_ok=True)
    phy, raw = phy.tocoo(), raw.tocoo()
    code_len = sum(n for _, _, n in s.exec_sections)
    mc = lifted.mode_check()
    stats = np.array([lifted.n_insn, lifted.n_ops, lifted.bad_bytes, code_len, len(lifted.syscalls),
                      lifted.unknown_syscall_sites, lifted.dropped_bytes, lifted.mode_bytes.get(1, 0)]
                     + [mc[k] for k in MODE_CHECK], dtype=np.int64)
    np.savez_compressed(out, pc=phy.col, pv=phy.data, rc=raw.col, rv=raw.data, stats=stats)
    return sha, None


def featurize(rows: list[Row], root: str | os.PathLike = ".", cache: str | os.PathLike = ".cache",
              workers: int | None = None, max_insn: int = 400_000, progress=print) -> dict[str, str]:
    """Extract features for every row not yet cached. Returns {sha256: error} for failures."""
    root, cache = Path(root), Path(cache)
    todo = [r for r in rows if not _cache_path(cache, r.sha256).exists()]
    errors: dict[str, str] = {}
    if not todo:
        return errors
    workers = workers or max(1, min(4, (os.cpu_count() or 2) - 1))
    # one math thread per worker; otherwise every process starts a full
    # OpenBLAS thread pool and memory runs out (children inherit this env)
    for var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[var] = "1"
    with ProcessPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_featurize_one, str(root / r.path), r.sha256, str(cache), max_insn) for r in todo]
        for i, f in enumerate(as_completed(futs), 1):
            sha, err = f.result()
            if err:
                errors[sha] = err
            if progress and (i % 25 == 0 or i == len(todo)):
                progress(f"  features {i}/{len(todo)}")
    return errors


def load_matrices(rows: list[Row], cache: str | os.PathLike = ".cache", cfg: features.FeatureConfig | None = None):
    """Stack cached features into (X_phylax, X_raw, kept_rows). Rows without a cache entry are dropped."""
    cfg = cfg or features.FeatureConfig()
    cache = Path(cache)
    pd, rd, kept = features.phylax_dim(cfg), cfg.raw_dim, []
    P, R = [], []
    for r in rows:
        p = _cache_path(cache, r.sha256)
        if not p.exists():
            continue
        z = np.load(p)
        P.append(sparse.csr_matrix((z["pv"], (np.zeros_like(z["pc"]), z["pc"])), shape=(1, pd)))
        R.append(sparse.csr_matrix((z["rv"], (np.zeros_like(z["rc"]), z["rc"])), shape=(1, rd)))
        kept.append(r)
    if not kept:
        return sparse.csr_matrix((0, pd)), sparse.csr_matrix((0, rd)), []
    return sparse.vstack(P).tocsr(), sparse.vstack(R).tocsr(), kept


LIFT_STATS = ["n_insn", "n_ops", "bad_bytes", "code_bytes", "syscall_sites", "unresolved_sites", "dropped_bytes", "alt_mode_bytes"] + MODE_CHECK


def lift_stats(rows: list[Row], cache: str | os.PathLike = ".cache") -> dict[str, dict[str, int]]:
    """Per-file lifting statistics saved alongside the features."""
    out = {}
    for r in rows:
        p = _cache_path(Path(cache), r.sha256)
        if p.exists():
            out[r.sha256] = dict(zip(LIFT_STATS, np.load(p)["stats"].tolist()))
    return out


def summary(rows: list[Row]) -> str:
    """A chip x label table, plus linkage, for the README / report."""
    from collections import Counter

    chips = sorted({r.chip for r in rows})
    c = Counter((r.chip, r.label) for r in rows)
    link = Counter((r.chip, r.linkage) for r in rows)
    lines = ["| chip | benign | malicious | static | dynamic |", "|---|---|---|---|---|"]
    for ch in chips:
        lines.append(f"| {ch} | {c[(ch, 'benign')]} | {c[(ch, 'malicious')]} | {link[(ch, 'static')]} | {link[(ch, 'dynamic')]} |")
    lines.append(f"| **total** | {sum(v for (_, l), v in c.items() if l == 'benign')} | "
                 f"{sum(v for (_, l), v in c.items() if l == 'malicious')} | "
                 f"{sum(v for (_, k), v in link.items() if k == 'static')} | "
                 f"{sum(v for (_, k), v in link.items() if k == 'dynamic')} |")
    return "\n".join(lines)
