import struct

import pytest

from phylax import dataset, packing
from phylax.lift import mode_switch_targets

from conftest import ROOT


def fake_upx(magic=b"UPX!", filesize=0x4000, big=False, u_file_size=0x4000) -> bytes:
    """A minimal ELF32 with UPX-shaped headers (synthetic: real tampered samples
    are still to come). Version 13, format 12 (linux/elf386)."""
    e = ">" if big else "<"
    ehdr = bytearray(52)
    ehdr[:6] = b"\x7fELF\x01" + (b"\x02" if big else b"\x01")
    struct.pack_into(e + "I", ehdr, 28, 52)                      # e_phoff
    struct.pack_into(e + "HHHH", ehdr, 42, 32, 1, 40, 0)        # phentsize, phnum, shentsize, shnum
    body = bytes((i * 151 + 7) % 256 for i in range(2048))      # stand-in for compressed data
    total = 52 + 32 + 24 + len(body) + 36
    phdr = struct.pack(e + "8I", 1, 0, 0x8048000, 0x8048000, total, total, 5, 0x1000)
    l_info = struct.pack(e + "I", 0) + magic + struct.pack(e + "HBB", 0, 13, 12)
    p_info = struct.pack(e + "III", 0, filesize, filesize)
    # PackHeader: magic, version, format, method, level, u_adler, c_adler, u_len,
    # c_len, u_file_size, filter bytes; then 4 trailing bytes
    ph = magic + bytes([13, 12, 14, 9]) + struct.pack("<5I", 0, 0, 0, 0, u_file_size) + bytes(4) + bytes(4)
    return bytes(ehdr) + phdr + l_info + p_info + body + ph


def test_detects_plain_upx():
    info = packing.detect(fake_upx())
    assert info.packer == "upx" and info.l_info == 84 and info.pack_header is not None


def test_detects_and_repairs_replaced_magic():
    raw = fake_upx(magic=b"\x0b\xad\xf0\x0d")
    info = packing.detect(raw)
    assert info.packer == "upx-tampered"
    fixed = packing.repair_upx(raw, info)
    assert packing.detect(fixed).packer == "upx"
    assert b"\x0b\xad\xf0\x0d" not in fixed and fixed.count(b"UPX!") == 2


def test_repairs_zeroed_p_info():
    raw = fake_upx(filesize=0, u_file_size=0x1234)
    info = packing.detect(raw)
    assert info.packer == "upx-tampered" and "zeroed" in " ".join(info.reasons)
    fixed = packing.repair_upx(raw, info)
    assert struct.unpack_from("<II", fixed, 84 + 12 + 4) == (0x1234, 0x1234)
    assert packing.detect(fixed).packer == "upx"


def test_benign_builds_are_not_packed(bins):
    for p in bins.glob("*.elf"):
        assert packing.detect(p.read_bytes()).packer == "none", p.name
    assert packing.repair_upx((bins / "syscall_probe-arm.elf").read_bytes()) is None


def test_malicious_rows_need_an_approval_reference(bins):
    with pytest.raises(ValueError, match="approval"):
        dataset.scan_dir(bins, "malicious", "test", root=ROOT)
    rows, _ = dataset.scan_dir(bins, "malicious", "test", root=ROOT, family="Mirai", approval_ref="ORG-1")
    assert rows and all(r.family == "mirai" and r.approval_ref == "ORG-1" and r.packed == "none" for r in rows)
    assert {r.endian for r in rows} == {"big", "little"}


def test_old_manifests_still_load(tmp_path):
    p = tmp_path / "old.csv"
    p.write_text("sha256,path,chip,label,source,package,linkage,stripped,size\n"
                 "ab,x,mips,benign,s,pkg,static,True,10\n", encoding="utf-8")
    (row,) = dataset.read_manifest(p)
    assert row.endian == "big" and row.packed == "" and row.family == ""


def test_mode_switch_targets():
    # MIPS32 jalx at 0x400100 to index 0x40 -> 0x400100, must be MIPS16
    w = ((0b011101 << 26) | (0x400100 >> 2)).to_bytes(4, "big")
    assert mode_switch_targets(w, "mips", 0, 0x400000) == [(0x400000, 0x400100, 1)]
    # MIPS16 jalx (x bit set) -> MIPS32; EXTEND prefix skips the next halfword
    imm = 0x401000 >> 2
    hi = 0b00011 << 11 | 1 << 10 | ((imm >> 16) & 0x1F) << 5 | (imm >> 21) & 0x1F
    m16 = (0xF000).to_bytes(2, "big") + (0x1800).to_bytes(2, "big") + hi.to_bytes(2, "big") + (imm & 0xFFFF).to_bytes(2, "big")
    assert mode_switch_targets(m16, "mips", 1, 0x400000) == [(0x400004, 0x401000, 0)]
    # ARM blx +0x100 with H=1 -> Thumb at site + 8 + 0x100 + 2
    blx = (0b1111101 << 25 | 1 << 24 | 0x40).to_bytes(4, "little")
    assert mode_switch_targets(blx, "arm", 0, 0x8000) == [(0x8000, 0x8000 + 8 + 0x100 + 2, 1)]
    assert mode_switch_targets(bytes(16), "x86", 0, 0) == []


def test_mips16_symbols_agree_with_window_modes():
    """Independent truth: MIPS function symbols record whether they are MIPS16."""
    from phylax.ingest import ingest
    from phylax.lift import lift_sample

    p = ROOT / "samples/benign/openwrt/mips/lighttpd__lighttpd"
    if not p.exists():
        pytest.skip("OpenWrt corpus not downloaded")
    c = lift_sample(ingest(p)).mode_check()
    assert c["sym_agree"] > 400
    assert c["sym_disagree"] / (c["sym_agree"] + c["sym_disagree"]) < 0.02


def test_real_upx_files_detect_repair_and_match(bins):
    """Clean programs packed by real UPX (scripts/pack_benign.py): detected, and a
    tampered copy is detected and repaired back to the untampered file."""
    files = sorted((ROOT / "samples/benign/upx").rglob("*__upx"))
    if not files:
        pytest.skip("no UPX-packed benign files (run scripts/pack_benign.py)")
    for p in files[::7]:
        raw = p.read_bytes()
        info = packing.detect(raw)
        assert info.packer == "upx" and info.l_info is not None, p.name
        big = raw[5] == 2
        bad = bytearray(raw.replace(b"UPX!", b"\x0b\xad\xf0\x0d"))
        orig_sizes = struct.unpack_from((">" if big else "<") + "II", raw, info.l_info + 16)
        struct.pack_into((">" if big else "<") + "II", bad, info.l_info + 16, 0, 0)
        tinfo = packing.detect(bytes(bad))
        assert tinfo.packer == "upx-tampered", p.name
        fixed = packing.repair_upx(bytes(bad), tinfo)
        size, block = struct.unpack_from((">" if big else "<") + "II", fixed, info.l_info + 16)
        # the file size is restored exactly; the block size may come back larger,
        # which `upx -d` accepts (every round trip in reports/upx_roundtrip.md is exact)
        assert size == orig_sizes[0] and block >= orig_sizes[1]
        assert fixed[info.l_info + 4: info.l_info + 8] == b"UPX!"


def test_tlsh_distance_and_clusters():
    from phylax import neardup

    a = "T1" + "A" * 70
    b = "T1" + "A" * 69 + "B"          # one body nibble differs
    c = "T1" + "F" * 70                # very different
    D = neardup.distances([a, b, c, ""])
    assert D[0, 0] == 0 and D[0, 1] == D[1, 0] and 0 < D[0, 1] < 10 and D[0, 2] > 100
    assert D[0, 3] == 10**6            # missing digest never clusters
    assert neardup.cluster([a, b, c, ""], 30) == [0, 0, 1, 2]
