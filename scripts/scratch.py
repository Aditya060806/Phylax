"""Project-internal scratch space with guaranteed cleanup.

All static decompression (repair_upx + `upx -d`) writes its transient files
here, under <ROOT>/.scratch/, instead of the system %TEMP%. This keeps the
repaired/decompressed bytes inside the project tree while they exist, and the
context manager always removes the subdir afterwards (even on Windows, where
read-only scratch files otherwise block deletion).

Pure file operations only: no subprocess, no dynamic code.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import stat
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _force_rw(func, path, exc):
    """rmtree onerror hook: clear the read-only bit, then retry the operation."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


@contextlib.contextmanager
def project_scratch(prefix: str = "unpack-"):
    base = ROOT / ".scratch"
    base.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    try:
        yield tmp
    finally:
        shutil.rmtree(tmp, onerror=_force_rw)
