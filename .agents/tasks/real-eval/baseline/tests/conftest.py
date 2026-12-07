from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "samples" / "benign_bin"
ARCHS = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64"]


@pytest.fixture(scope="session")
def bins():
    missing = [a for a in ARCHS if not (BIN / f"syscall_probe-{a}.elf").exists()]
    if missing:
        pytest.skip(f"benign builds missing ({missing}); run scripts/build_benign.ps1")
    return BIN
