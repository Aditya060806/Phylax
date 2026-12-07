"""scripts/import_bazaar.py end to end, on benign and synthetic files only (never malware).

Everything runs inside scripts/scratch.project_scratch() (ROOT/.scratch): manifest
paths are relative to ROOT, and pytest's tmp_path may sit on another drive."""
import csv
import hashlib
import os
import re
import shutil
import stat
import sys

import pytest

from phylax import dataset, packing
from phylax.ingest import parse_elf

from conftest import ROOT, synthetic_elf64

pyzipper = pytest.importorskip("pyzipper")
sys.path.insert(0, str(ROOT / "scripts"))
import import_bazaar  # noqa: E402
from fetch_bazaar import PROV_FIELDS  # noqa: E402
from scratch import project_scratch  # noqa: E402

APPROVAL = "test approval: benign and synthetic files only"


def _upx_path():
    local = ROOT / "tools" / "upx" / "upx.exe"
    return str(local) if local.exists() else shutil.which("upx")


def _provenance(zdir, samples, missing=()):
    """samples: (family, bytes, first_seen, download date). Writes an AES ZIP per sample
    (except the indices in `missing`) and provenance.csv with absolute zip paths.
    Returns the SHA256 of every sample, in order."""
    rows = []
    for i, (fam, data, first_seen, downloaded) in enumerate(samples):
        sha = hashlib.sha256(data).hexdigest()
        zp = zdir / fam / f"{sha}.zip"
        if i not in missing:
            zp.parent.mkdir(parents=True, exist_ok=True)
            with pyzipper.AESZipFile(zp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
                z.setpassword(b"infected")
                z.writestr(sha, data)
        rows.append({"sha256": sha, "chip_hint": "", "family": fam, "signature": fam.capitalize(),
                     "first_seen": f"{first_seen} 12:00:00", "file_name": sha, "file_size": len(data), "tlsh": "",
                     "role": "train+test", "source": "malwarebazaar", "approval_ref": APPROVAL,
                     "downloaded_at": f"{downloaded}T10:00:00+00:00", "zip_path": str(zp), "status": "ok"})
    zdir.mkdir(parents=True, exist_ok=True)
    with (zdir / "provenance.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=PROV_FIELDS)
        w.writeheader()
        w.writerows(rows)
    return [r["sha256"] for r in rows]


def _log(out):
    with (out / "import_log.csv").open(newline="", encoding="utf-8") as f:
        return {r["sha256"]: r for r in csv.DictReader(f)}


def _flip_text_byte(raw: bytes) -> bytes:
    b = parse_elf(raw)
    text = b.get_section(".text")
    out = bytearray(raw)
    out[text.offset + text.size // 2] ^= 0xFF
    return bytes(out)


def test_import_end_to_end_is_reproducible(bins):
    x64 = (bins / "syscall_probe-x86_64.elf").read_bytes()
    samples = [
        ("mirai", (bins / "syscall_probe-arm.elf").read_bytes(), "2025-01-10", "2026-12-01"),
        ("tsunami", x64, "2025-02-11", "2026-12-02"),
        ("gafgyt", _flip_text_byte(x64), "2025-03-12", "2026-12-03"),               # near-copy of the tsunami one
        ("mozi", synthetic_elf64(3, 0x1000, flags_1=dataset.DF_1_PIE), "2025-04-13", "2026-12-04"),  # static-PIE
        ("tsunami", synthetic_elf64(1, 0), "2025-05-14", "2026-12-05"),            # relocatable object
        ("mirai", synthetic_elf64(2, 0x1000, machine=21), "2025-06-15", "2026-12-06"),  # PPC64
    ]
    benign = dataset.Row(sha256="b" * 64, path="samples/benign/openwrt/arm/x__y", chip="arm", label="benign",
                         source="openwrt-23.05.5", package="x", linkage="static", stripped=True, size=10,
                         packed="none", endian="little")
    stale = dataset.Row(sha256="c" * 64, path="samples/malicious/bazaar_elf/arm/old.bin.locked", chip="arm",
                        label="malicious", source="malwarebazaar", package="mb-mirai-g000", linkage="static",
                        stripped=True, size=10, family="mirai", packed="none", endian="little",
                        collected="2026-01-01", approval_ref="old")
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        shas = _provenance(zips, samples)
        dataset.write_manifest(man, [benign, stale])
        argv = ["--zips", str(zips), "--out", str(out), "--manifest", str(man), "--upx", str(tmp / "no-upx.exe")]
        assert import_bazaar.main(argv) == 0

        rows = dataset.read_manifest(man)
        assert [r for r in rows if r.label == "benign"] == [benign]
        mal = {r.sha256: r for r in rows if r.label == "malicious"}
        assert set(mal) == set(shas[:4])                    # stale row gone; REL and PPC64 not imported
        for sha, (fam, _, first_seen, downloaded) in zip(shas[:4], samples):
            r = mal[sha]
            assert (r.source, r.family, r.first_seen, r.collected, r.approval_ref) == (
                "malwarebazaar", fam, first_seen, downloaded, APPROVAL)
            assert re.fullmatch(r"mb-g\d{3}", r.package)
        assert mal[shas[1]].package == mal[shas[2]].package  # one group across two families
        assert mal[shas[3]].chip == "x86_64"

        log = _log(out)
        assert sorted(log) == sorted(shas)
        assert [log[s]["status"] for s in shas] == ["imported"] * 4 + ["excluded"] * 2
        assert "relocatable" in log[shas[4]]["reason"]
        assert "unsupported architecture" in log[shas[5]]["reason"] and "PPC64" in log[shas[5]]["reason"]
        assert all(log[s]["unpack"] == "not packed" and log[s]["group"] == mal[s].package for s in shas[:4])
        locked = sorted(out.rglob("*.bin.locked"))
        assert len(locked) == 4 and all(not os.stat(p).st_mode & stat.S_IWRITE for p in locked)

        files = [man, out / "import_log.csv", out / "label_qa.csv"]
        before, listing = [p.read_bytes() for p in files], sorted(out.rglob("*"))
        assert import_bazaar.main(argv) == 0
        assert [p.read_bytes() for p in files] == before and sorted(out.rglob("*")) == listing

        stray = out / "x86_64" / "stray.bin.locked"
        stray.write_bytes(b"left over from an earlier import")
        with pytest.raises(SystemExit):
            import_bazaar.main(argv)
        assert man.read_bytes() == before[0]
        stray.unlink()

        zips2, out2 = tmp / "zips2", tmp / "out2"
        _provenance(zips2, samples[:2], missing={1})
        with pytest.raises(SystemExit):
            import_bazaar.main(["--zips", str(zips2), "--out", str(out2), "--manifest", str(man),
                                "--upx", str(tmp / "no-upx.exe")])
        assert not out2.exists() and man.read_bytes() == before[0]


def test_unpack_with_status_reports_why(bins):
    upx = _upx_path()
    files = sorted((ROOT / "samples" / "benign" / "upx").rglob("*__upx"))
    if upx is None or not files:
        pytest.skip("needs upx and the UPX-packed clean programs (scripts/pack_benign.py)")
    packed = min(files, key=lambda p: p.stat().st_size).read_bytes()
    assert import_bazaar.unpack_with_status(upx, (bins / "syscall_probe-arm.elf").read_bytes()) == (None, "not packed")
    assert import_bazaar.unpack_with_status(None, packed) == (None, "no upx")
    out, status = import_bazaar.unpack_with_status(upx, packed)
    assert status == "ok" and out is not None and not packing.detect(out).packed
    out, status = import_bazaar.unpack_with_status(upx, packed[:-64])
    assert out is None and status.startswith("failed: ") and len(status) > len("failed: ")
    assert ".scratch" not in status                     # upx's own words, never the random scratch path


def _benign_upx_pair():
    """(packed, original) for one UPX-packed clean program of the benign manifest rows."""
    rows = dataset.read_manifest(ROOT / "data" / "manifest.csv")
    originals = {(r.package, r.chip): r for r in rows if r.label == "benign" and r.packed == "none"}
    for r in rows:
        o = originals.get((r.package, r.chip))
        if r.label == "benign" and r.packed == "upx" and o and (ROOT / r.path).exists() and (ROOT / o.path).exists():
            return ROOT / r.path, ROOT / o.path
    return None


def test_twin_identical_to_selected_original_keeps_original_metadata():
    upx, pair = _upx_path(), _benign_upx_pair()
    if upx is None or pair is None:
        pytest.skip("needs upx and a UPX-packed clean program with its original")
    samples = [("mirai", pair[0].read_bytes(), "2025-07-01", "2026-12-01"),
               ("gafgyt", pair[1].read_bytes(), "2024-03-02", "2026-12-02")]
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        p_sha, o_sha = _provenance(zips, samples)
        assert import_bazaar.main(["--zips", str(zips), "--out", str(out), "--manifest", str(man),
                                   "--upx", upx]) == 0
        rows = {r.sha256: r for r in dataset.read_manifest(man)}
        assert set(rows) == {p_sha, o_sha}                  # the twin is the original: no third row
        orig = rows[o_sha]
        assert (orig.family, orig.first_seen, orig.collected) == ("gafgyt", "2024-03-02", "2026-12-02")
        assert rows[p_sha].family == "mirai" and rows[p_sha].package == orig.package
        log = _log(out)
        assert log[p_sha]["unpack"] == "ok" and log[p_sha]["unpacked_sha256"] == o_sha
        assert log[p_sha]["twin"] == f"identical to selected original {o_sha}"
        assert len(list(out.rglob("*.bin.locked"))) == 2


# ---------------------------------------------------------------- fail-closed guards
def _zip(zp, members, pwd=b"infected"):
    """An AES ZIP holding `members` ((name, bytes) pairs), encrypted with `pwd`."""
    zp.parent.mkdir(parents=True, exist_ok=True)
    with pyzipper.AESZipFile(zp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(pwd)
        for name, data in members:
            z.writestr(name, data)


def _set_provenance(zdir, **changes):
    """Overwrite fields of every provenance.csv row."""
    path = zdir / "provenance.csv"
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r.update(changes)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=PROV_FIELDS)
        w.writeheader()
        w.writerows(rows)


def _argv(tmp, zips, out, man):
    return ["--zips", str(zips), "--out", str(out), "--manifest", str(man), "--upx", str(tmp / "no-upx.exe")]


def _benign_row(sha, size=10):
    return dataset.Row(sha256=sha, path="samples/benign_bin/syscall_probe-arm.elf", chip="arm", label="benign",
                       source="zig-musl", package="syscall_probe", linkage="static", stripped=False, size=size,
                       packed="none", endian="little")


def _stops(argv, man, out, before, words):
    """The run stops with `words` in its message, writes no out dir and leaves the manifest as it was."""
    with pytest.raises(SystemExit) as e:
        import_bazaar.main(argv)
    assert words in str(e.value.code)
    assert not out.exists()
    assert (man.read_bytes() if man.exists() else None) == before


def test_parse_raising_stops_the_import(bins, monkeypatch):
    """A parse that raises (the "bad cast" crash) stops the run, for an original and for a twin."""
    arm = (bins / "syscall_probe-arm.elf").read_bytes()
    twin = _flip_text_byte(arm)
    real_parse = import_bazaar.parse_elf
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        _provenance(zips, [("mirai", arm, "2025-01-10", "2026-12-01")])
        dataset.write_manifest(man, [_benign_row("b" * 64)])
        before = man.read_bytes()

        def boom(raw):
            raise RuntimeError("bad cast")
        monkeypatch.setattr(import_bazaar, "parse_elf", boom)
        _stops(_argv(tmp, zips, out, man), man, out, before, "could not be read or parsed")

        def boom_on_twin(raw):
            if raw == twin:
                raise RuntimeError("bad cast")
            return real_parse(raw)
        monkeypatch.setattr(import_bazaar, "parse_elf", boom_on_twin)
        monkeypatch.setattr(import_bazaar, "unpack_with_status", lambda upx, data: (twin, "ok"))
        _stops(_argv(tmp, zips, out, man), man, out, before, "unpacked twin(s) could not be parsed")


@pytest.mark.parametrize("field,value", [("approval_ref", ""), ("approval_ref", "   "),
                                         ("downloaded_at", "06/12/2026 10:00"), ("downloaded_at", "")])
def test_incomplete_provenance_stops_the_import(bins, field, value):
    """No approval wording or no download date: nothing is written."""
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        _provenance(zips, [("mirai", (bins / "syscall_probe-arm.elf").read_bytes(), "2025-01-10", "2026-12-01")])
        _set_provenance(zips, **{field: value})
        _stops(_argv(tmp, zips, out, man), man, out, None, "provenance row(s) incomplete: nothing written")


def test_sha256_already_a_benign_row_stops_the_import(bins):
    """A sample that is already a benign row never replaces or duplicates it."""
    arm = (bins / "syscall_probe-arm.elf").read_bytes()
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        (sha,) = _provenance(zips, [("mirai", arm, "2025-01-10", "2026-12-01")])
        dataset.write_manifest(man, [_benign_row(sha, len(arm))])
        _stops(_argv(tmp, zips, out, man), man, out, man.read_bytes(), "1 SHA256 collision(s)")


def test_changed_locked_file_stops_the_import(bins):
    """After a good run, an expected locked file whose bytes changed stops the next run."""
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        _provenance(zips, [("mirai", (bins / "syscall_probe-arm.elf").read_bytes(), "2025-01-10", "2026-12-01")])
        argv = _argv(tmp, zips, out, man)
        assert import_bazaar.main(argv) == 0
        (p,) = sorted(out.rglob("*.bin.locked"))
        os.chmod(p, stat.S_IREAD | stat.S_IWRITE)
        data = bytearray(p.read_bytes())
        data[-1] ^= 0xFF
        p.write_bytes(bytes(data))
        os.chmod(p, stat.S_IREAD)
        before = man.read_bytes()
        with pytest.raises(SystemExit) as e:
            import_bazaar.main(argv)
        assert "0 stray and 1 changed file(s)" in str(e.value.code)
        assert man.read_bytes() == before and p.read_bytes() == bytes(data)


def test_content_problems_are_excluded_with_their_reason(bins):
    """A hash mismatch, a file that is not an ELF, a 2-member ZIP and a wrong-password ZIP
    are excluded and logged with their reason; the good sample is imported."""
    arm = (bins / "syscall_probe-arm.elf").read_bytes()
    x64 = (bins / "syscall_probe-x86_64.elf").read_bytes()
    text = b"just some text, not an executable file at all " * 4
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        good, = _provenance(zips, [("mirai", x64, "2025-01-10", "2026-12-01")])
        with (zips / "provenance.csv").open(newline="", encoding="utf-8") as f:
            template = next(csv.DictReader(f))
        cases = {  # sha256 in provenance -> (members, password, expected reason)
            hashlib.sha256(b"something else").hexdigest(): ([("x", arm)], b"infected", "hash mismatch"),
            hashlib.sha256(text).hexdigest(): ([("x", text)], b"infected", "not an ELF"),
            hashlib.sha256(b"two").hexdigest(): ([("a", arm), ("b", x64)], b"infected",
                                                 "zip has 2 files (expected 1)"),
            hashlib.sha256(arm).hexdigest(): ([("x", arm)], b"wrong", "unreadable zip: RuntimeError"),
        }
        rows = [template]
        for sha, (members, pwd, _) in cases.items():
            zp = zips / "gafgyt" / f"{sha}.zip"
            _zip(zp, members, pwd)
            rows.append({**template, "sha256": sha, "family": "gafgyt", "zip_path": str(zp)})
        with (zips / "provenance.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=PROV_FIELDS)
            w.writeheader()
            w.writerows(rows)
        assert import_bazaar.main(_argv(tmp, zips, out, man)) == 0
        log = _log(out)
        assert log[good]["status"] == "imported"
        for sha, (_, _, reason) in cases.items():
            assert (log[sha]["status"], log[sha]["reason"]) == ("excluded", reason)
        assert [r.sha256 for r in dataset.read_manifest(man)] == [good]


def test_dropped_and_duplicate_twins_are_logged(bins, monkeypatch):
    """A twin on another chip is dropped; a twin equal to an earlier sample's twin is not
    written again. Both are logged, and neither gets a row."""
    x64 = (bins / "syscall_probe-x86_64.elf").read_bytes()
    arm = (bins / "syscall_probe-arm.elf").read_bytes()
    a, b = synthetic_elf64(2, 0x401000), synthetic_elf64(2, 0x402000)
    shared = _flip_text_byte(x64)                         # x86_64, equal to no original
    twins = {x64: arm, a: shared, b: shared}
    monkeypatch.setattr(import_bazaar, "unpack_with_status", lambda upx, data: (twins[data], "ok"))
    with project_scratch("test-import-") as tmp:
        zips, out, man = tmp / "zips", tmp / "out", tmp / "manifest.csv"
        s_x, s_a, s_b = _provenance(zips, [("mirai", x64, "2025-01-10", "2026-12-01"),
                                           ("gafgyt", a, "2025-02-10", "2026-12-02"),
                                           ("tsunami", b, "2025-03-10", "2026-12-03")])
        assert import_bazaar.main(_argv(tmp, zips, out, man)) == 0
        log = _log(out)
        assert log[s_x]["twin"] == "dropped: chip arm, original x86_64"
        first, second = sorted([s_a, s_b])
        assert log[first]["twin"] == "written"
        assert log[second]["twin"] == f"identical to twin of {first}"
        assert log[first]["unpacked_sha256"] == log[second]["unpacked_sha256"] == hashlib.sha256(shared).hexdigest()
        rows = {r.sha256 for r in dataset.read_manifest(man)}
        assert rows == {s_x, s_a, s_b, hashlib.sha256(shared).hexdigest()}
        assert len(list(out.rglob("*__unpacked.bin.locked"))) == 1
