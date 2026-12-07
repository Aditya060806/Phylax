import shutil
import sys

import pytest

from phylax import dataset, scan
from phylax.ingest import ingest
from phylax.lift import lift_sample

from conftest import ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import scan_unpacked  # noqa: E402

MANIFEST = ROOT / "data" / "manifest.csv"


def _upx_available() -> bool:
    return (ROOT / "tools" / "upx" / "upx.exe").exists() or shutil.which("upx") is not None


def _packed_with_original():
    """Yield (packed_path, original_path) pairs: a UPX-packed clean program and
    its unpacked original (same chip, file name without "__upx", packed=='none').
    The file name, not the package, pairs them: one package can ship several
    programs (mksh ships lksh and mksh), and each may have its own packed twin."""
    rows = dataset.read_manifest(MANIFEST)
    originals = {(r.chip, r.path.rsplit("/", 1)[-1]): r for r in rows if r.packed == "none"}
    pairs = []
    for r in rows:
        if r.packed != "upx" or not r.path.endswith("__upx"):
            continue
        orig = originals.get((r.chip, r.path.rsplit("/", 1)[-1][: -len("__upx")]))
        if orig is None:
            continue
        pp, op = ROOT / r.path, ROOT / orig.path
        if pp.exists() and op.exists():
            pairs.append((pp, op))
    return pairs


@pytest.mark.skipif(not _upx_available(), reason="upx not available (tools/upx/upx.exe or PATH)")
def test_unpacked_scan_matches_original():
    pairs = _packed_with_original()
    if not pairs:
        pytest.skip("no UPX-packed clean programs with an unpacked original in the manifest")
    for packed, original in pairs[:3]:
        got = scan_unpacked.scan_path(packed)
        s = ingest(original)
        want = scan.scan_sample(s, lift_sample(s))
        for key in ("sha256", "chip", "syscalls", "string_evidence", "packer"):
            assert got[key] == want[key], f"{packed.name}: {key}"
        assert got["packer"] == "none"
        assert got["outer_packer"] == "upx"
