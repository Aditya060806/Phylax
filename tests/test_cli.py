from scipy import sparse

from phylax import cli, dataset


# `phylax build` lists every failure with its full sha256, not just the first few
def test_build_lists_every_failure(monkeypatch, capsys):
    errors = {f"{i:02d}" + "ab" * 31: f"boom {i}" for i in range(12)}
    monkeypatch.setattr(dataset, "read_manifest", lambda *a, **k: [])
    monkeypatch.setattr(dataset, "featurize", lambda *a, **k: dict(errors))
    monkeypatch.setattr(dataset, "load_matrices",
                        lambda *a, **k: (sparse.csr_matrix((0, 1)), sparse.csr_matrix((0, 1)), []))
    assert cli.main(["build", "--workers", "1"]) == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "failed" in ln]
    assert len(lines) == 12
    for sha, err in errors.items():
        assert f"  failed {sha}: {err}" in lines
