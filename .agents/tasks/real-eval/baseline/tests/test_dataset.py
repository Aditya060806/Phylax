from phylax import dataset

from conftest import ARCHS, ROOT


def test_scan_dir_finds_every_chip_and_dedupes(bins, tmp_path):
    rows, _ = dataset.scan_dir(bins, "benign", "zig-musl", root=ROOT)
    assert {r.chip for r in rows} >= set(ARCHS)
    assert all(r.linkage == "static" for r in rows)
    merged, added = dataset.merge([], rows)
    merged2, added2 = dataset.merge(merged, rows)
    assert added == len(rows) and added2 == 0 and len(merged2) == len(rows)


def test_manifest_round_trip(bins, tmp_path):
    rows, _ = dataset.scan_dir(bins, "benign", "zig-musl", root=ROOT)
    path = tmp_path / "m.csv"
    dataset.write_manifest(path, rows)
    back = dataset.read_manifest(path)
    assert sorted(r.sha256 for r in back) == sorted(r.sha256 for r in rows)
    assert all(isinstance(r.size, int) and isinstance(r.stripped, bool) for r in back)


def test_featurize_caches_and_stacks(bins, tmp_path):
    rows, _ = dataset.scan_dir(bins, "benign", "zig-musl", root=ROOT)
    rows = [r for r in rows if r.package == "syscall_probe"]
    errors = dataset.featurize(rows, root=ROOT, cache=tmp_path, workers=2, progress=None)
    assert errors == {}
    Xp, Xr, kept = dataset.load_matrices(rows, cache=tmp_path)
    assert Xp.shape[0] == Xr.shape[0] == len(kept) == len(rows)
    # second call finds everything cached
    assert dataset.featurize(rows, root=ROOT, cache=tmp_path, progress=None) == {}


def test_rejects_unknown_label(bins):
    import pytest

    with pytest.raises(ValueError):
        dataset.scan_dir(bins, "suspicious", "x")
