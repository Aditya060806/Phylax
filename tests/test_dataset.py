import hashlib

import lief
import pytest

from phylax import dataset
from phylax.ingest import parse_elf

from conftest import ARCHS, ROOT, synthetic_elf64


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


def elf_fingerprint(b) -> dict:
    """Everything PHYLAX reads from a parsed ELF, in comparable (JSON-safe) form.
    Call it while the caller holds `b`: sub-objects of a temporary Binary dangle."""
    def sha(data) -> str:
        return hashlib.sha256(bytes(data)).hexdigest()

    def sym(x) -> list:
        return [x.name, x.value, x.size, str(x.type), x.shndx, x.other]

    h = b.header
    code = [(s.virtual_address, s.size) for s in b.sections
            if s.has(lief.ELF.Section.FLAGS.EXECINSTR) and s.size > 0 and s.type != lief.ELF.Section.TYPE.NOBITS]
    if not code:  # no section headers: the executable LOAD segments, as ingest() falls back to
        code = [(g.virtual_address, g.physical_size) for g in b.segments
                if g.type == lief.ELF.Segment.TYPE.LOAD and g.has(lief.ELF.Segment.FLAGS.X)]
    return {
        "header": [str(h.file_type), str(h.machine_type), str(h.identity_class), str(h.identity_data), h.entrypoint],
        "has_interpreter": b.has_interpreter,
        "sections": [[s.name, str(s.type), int(s.flags), s.virtual_address, s.size, s.offset, sha(s.content)]
                     for s in b.sections],
        "segments": [[str(g.type), str(g.flags), g.virtual_address, g.file_offset, g.physical_size, g.virtual_size,
                      sha(g.content)] for g in b.segments],
        "symtab": [sym(x) for x in b.symtab_symbols],
        "dynsym": [sym(x) for x in b.dynamic_symbols],
        "symbols": [x.name for x in b.symbols],
        "imported": [f.name for f in b.imported_functions],
        "exported": [[f.name, f.address] for f in b.exported_functions],
        "dynamic": [[str(e.tag), e.value] for e in b.dynamic_entries],
        "code": [sha(b.get_content_from_virtual_address(va, n)) for va, n in code],
    }


def test_parse_elf_matches_list_parse(bins):
    """On complete files, parsing from the bytes object gives exactly what the old
    list(raw) form gave (truncated files differ: see the next test)."""
    files = sorted(bins.glob("*.elf"))
    assert files
    for p in files:
        raw = p.read_bytes()
        new = parse_elf(raw)
        old = lief.ELF.parse(list(raw))
        assert new is not None and old is not None, p.name
        assert elf_fingerprint(new) == elf_fingerprint(old), p.name


def test_parse_elf_truncated_segment_size_is_bytes_present():
    """A file shorter than its PT_LOAD's p_filesz: parse_elf reports the bytes present
    as the segment's size (the old list form reported p_filesz). 30 malware rows depend
    on this, and the feature cache key would not notice a change in LIEF."""
    full = synthetic_elf64(2, 0x401000)
    assert len(full) == 1144
    raw = full[:-100]
    b = parse_elf(raw)
    assert b is not None
    loads = [g.physical_size for g in b.segments if g.type == lief.ELF.Segment.TYPE.LOAD]
    assert loads == [len(raw)] == [1044]


def test_program_classification():
    """ELF type DYN without a loader is a program when it is static-PIE (DF_1_PIE, or
    no PT_DYNAMIC and a non-zero entry point); a shared library or an object is not."""
    def reason(**kw):
        b = parse_elf(synthetic_elf64(**kw))
        assert b is not None
        return dataset.non_program_reason(b)

    assert reason(e_type=2, entry=0x401000) is None                           # EXEC
    assert reason(e_type=3, entry=0x1000, flags_1=dataset.DF_1_PIE) is None   # static-PIE
    assert reason(e_type=3, entry=0, flags_1=0x1) == "shared library"         # DF_1_NOW only, entry 0
    assert reason(e_type=3, entry=0x1000) is None                             # packed static-PIE: no PT_DYNAMIC
    assert "relocatable" in reason(e_type=1, entry=0)                         # REL
    assert reason(e_type=3, entry=0x1000, interp=True) is None                # PIE with a loader


def test_benign_rows_and_libraries_keep_their_class():
    """The static-PIE rule changes no benign file's class: every benign manifest row is
    still a program and every OpenWrt .so is still a shared library."""
    rows = [r for r in dataset.read_manifest(ROOT / "data" / "manifest.csv")
            if r.label == "benign" and (ROOT / r.path).exists()]
    libs = sorted((ROOT / "samples" / "benign" / "openwrt").glob("*/*.so*"))
    if not rows or not libs:
        pytest.skip("benign corpus not downloaded")
    for r in rows:
        b = parse_elf((ROOT / r.path).read_bytes())
        assert dataset.non_program_reason(b) is None, r.path
    for p in libs:
        b = parse_elf(p.read_bytes())
        assert dataset.non_program_reason(b) == "shared library", p.name


def test_row_from_file_agrees_with_scan_dir(bins, tmp_path):
    rows, _ = dataset.scan_dir(bins, "benign", "zig-musl", root=ROOT)
    one = [dataset.row_from_file(p, "benign", "zig-musl", root=ROOT) for p in sorted(bins.rglob("*")) if p.is_file()]
    assert [row for row, _ in one if row is not None] == rows
    note = tmp_path / "notes.txt"
    note.write_bytes(b"not an executable")
    assert dataset.row_from_file(note, "benign", "x") == (None, dataset.NOT_ELF)
    with pytest.raises(ValueError, match="approval"):
        dataset.row_from_file(bins / "syscall_probe-arm.elf", "malicious", "x", root=ROOT)
