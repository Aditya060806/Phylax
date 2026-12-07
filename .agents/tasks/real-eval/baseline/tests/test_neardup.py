import shutil
import sys

import numpy as np
import pytest

from phylax import dataset, neardup

from conftest import ROOT

MANIFEST = ROOT / "data" / "manifest.csv"


def _buf(seed: int, n: int) -> bytes:
    """Deterministic high-variance bytes so digests are stable across runs."""
    return np.random.default_rng(seed).integers(0, 256, size=n, dtype=np.uint8).tobytes()


def _upx_path():
    local = ROOT / "tools" / "upx" / "upx.exe"
    return str(local) if local.exists() else shutil.which("upx")


def _packed_with_original():
    """(packed_path, original_path) pairs: a UPX-packed clean program and its
    unpacked original (same package + chip, packed=='none')."""
    rows = dataset.read_manifest(MANIFEST)
    originals = {(r.package, r.chip): r for r in rows if r.packed == "none"}
    pairs = []
    for r in rows:
        if r.packed != "upx":
            continue
        orig = originals.get((r.package, r.chip))
        if orig is not None and (ROOT / r.path).exists() and (ROOT / orig.path).exists():
            pairs.append((ROOT / r.path, ROOT / orig.path))
    return pairs


def test_digest_roundtrips_through_parse():
    d = neardup.digest(_buf(1, 2048))
    assert d is not None and d.startswith("T1") and len(d) == 72
    assert neardup.parse(d) is not None


def test_digest_is_deterministic_and_self_distance_zero():
    data = _buf(2, 2048)
    d1, d2 = neardup.digest(data), neardup.digest(data)
    assert d1 == d2
    D = neardup.distances([d1, d2])
    assert D[0, 0] == 0 and D[0, 1] == 0


def test_too_small_or_flat_inputs_return_none():
    assert neardup.digest(b"") is None
    assert neardup.digest(b"too short to hash") is None   # < 50 bytes
    assert neardup.digest(b"\x00" * 4096) is None         # no bucket spread -> q3 == 0


def test_near_edit_is_close_unrelated_is_far():
    a = bytearray(_buf(3, 4096))
    b = bytearray(a)
    b[2000] ^= 0xFF                                        # single-byte change, same length
    da, db, du = neardup.digest(bytes(a)), neardup.digest(bytes(b)), neardup.digest(_buf(99, 4096))
    assert da and db and du
    D = neardup.distances([da, db, du])
    assert 0 < D[0, 1] <= neardup.NEAR                     # near-copy: small positive distance
    assert D[0, 2] > 100                                   # unrelated: large distance
    assert D[0, 2] > D[0, 1]


def test_cluster_groups_near_copies():
    a = bytearray(_buf(4, 4096))
    a_edit = bytearray(a)
    a_edit[1234] ^= 0x5A
    digests = [neardup.digest(bytes(a)), neardup.digest(bytes(a_edit)), neardup.digest(_buf(777, 4096))]
    labels = neardup.cluster(digests, neardup.NEAR)
    assert labels[0] == labels[1]                          # near-identical pair grouped
    assert labels[2] != labels[0]                          # unrelated file separated


@pytest.mark.skipif(_upx_path() is None, reason="upx not available (tools/upx/upx.exe or PATH)")
def test_import_groups_packed_by_unpacked_content():
    """Acceptance (FEAT-003): import groups on UNPACKED content. A packed clean
    program's unpacked bytes digest-cluster with the original at GROUP_DISTANCE,
    while the packed stub's own digest does not."""
    pairs = _packed_with_original()
    if not pairs:
        pytest.skip("no UPX-packed clean programs with an unpacked original in the manifest")
    sys.path.insert(0, str(ROOT / "scripts"))
    import import_bazaar  # noqa: E402  (imports phylax cleanly; exposes unpack())

    upx = _upx_path()
    checked = 0
    for packed, original in pairs[:3]:
        packed_raw = packed.read_bytes()
        original_raw = original.read_bytes()
        unpacked = import_bazaar.unpack(upx, packed_raw)
        if unpacked is None:
            continue
        d_unpacked = neardup.digest(unpacked)
        d_original = neardup.digest(original_raw)
        d_packed = neardup.digest(packed_raw)
        assert d_unpacked and d_original and d_packed

        D = neardup.distances([d_original, d_unpacked, d_packed])
        assert D[0, 1] <= import_bazaar.GROUP_DISTANCE            # unpacked content groups with original
        assert D[0, 2] > import_bazaar.GROUP_DISTANCE            # the packed stub does not
        assert neardup.cluster([d_original, d_unpacked], import_bazaar.GROUP_DISTANCE) == [0, 0]
        assert neardup.cluster([d_original, d_packed], import_bazaar.GROUP_DISTANCE) == [0, 1]
        checked += 1
    if checked == 0:
        pytest.skip("packed clean programs could not be unpacked in this environment")
