import os
import re
import stat
from collections import Counter
from pathlib import Path

import pytest

from phylax import features
from phylax.features import strings_consts
from phylax.ingest import ingest
from phylax.lift import lift_sample

from conftest import ARCHS, ROOT

PROBE_SYSCALLS = {"socket", "bind", "listen", "setsockopt", "prctl", "fork", "setsid", "kill", "getpid"}


@pytest.mark.parametrize("arch", ARCHS)
def test_detects_chip(bins, arch):
    assert ingest(bins / f"syscall_probe-{arch}.elf").arch.name == arch


@pytest.mark.parametrize("arch", ARCHS)
def test_syscalls_recovered_on_every_chip(bins, arch):
    from phylax.features.syscalls import profile
    got = profile(lift_sample(ingest(bins / f"syscall_probe-{arch}.elf")).syscalls)
    assert PROBE_SYSCALLS <= got, f"missing on {arch}: {PROBE_SYSCALLS - got}"


def test_tokens_carry_no_register_names(bins):
    r = lift_sample(ingest(bins / "syscall_probe-x86_64.elf"))
    vocab = set(r.tokens)
    assert not any(re.search(r"RAX|EAX|RSP|r\d|sp\b", t) for t in vocab)


def test_feature_vectors_have_fixed_shape(bins):
    cfg = features.FeatureConfig()
    shapes = set()
    for a in ARCHS:
        s = ingest(bins / f"syscall_probe-{a}.elf")
        p, r = features.extract(s, lift_sample(s), cfg)
        shapes.add((p.shape, r.shape))
    assert shapes == {((1, features.phylax_dim(cfg)), (1, cfg.raw_dim))}


def test_string_filter_drops_arch_words():
    raw = b"\x00GCC: (GNU) 9.3 arm-linux\x00/proc/net/tcp\x00.text\x00/bin/busybox\x00"
    assert strings_consts.strings(raw) == ["/proc/net/tcp", "/bin/busybox"]


def test_quarantine_copy_is_read_only(bins, tmp_path):
    s = ingest(bins / "syscall_probe-arm.elf", qdir=tmp_path)
    q = tmp_path / f"{s.sha256}.bin.locked"
    assert q.exists() and not (os.stat(q).st_mode & stat.S_IWRITE)
    os.chmod(q, stat.S_IWRITE)  # let pytest clean up


def test_package_never_executes_anything():
    banned = re.compile(r"\bsubprocess\b|os\.system|os\.exec|os\.spawn|Popen|\beval\(|\bexec\(")
    hits = [p.name for p in (ROOT / "phylax").rglob("*.py") if banned.search(p.read_text(encoding="utf-8"))]
    assert hits == []


def test_mips16_code_is_decoded():
    """OpenWrt builds much MIPS code as MIPS16e; it must be lifted, not dropped."""
    p = ROOT / "samples/benign/openwrt/mips/dnsmasq__dnsmasq"
    if not p.exists():
        pytest.skip("OpenWrt corpus not downloaded (scripts/fetch_openwrt.py)")
    s = ingest(p)
    r = lift_sample(s)
    code = sum(n for _, _, n in s.exec_sections)
    assert r.mode_bytes.get(1, 0) > 0, "no MIPS16 windows detected"
    assert r.bad_bytes / code < 0.10


def test_mode_switch_neutralisation():
    """jalx -> jal (MIPS32), MIPS16 jalx -> jal, ARM blx -> bl, Thumb blx -> bl."""
    from phylax.lift import neutralise_mode_switches as nm

    jalx = ((0b011101 << 26) | 0x100040).to_bytes(4, "big")
    assert int.from_bytes(nm(jalx, "mips", 0), "big") >> 26 == 0b000011
    assert int.from_bytes(nm(jalx[::-1], "mipsel", 0), "little") >> 26 == 0b000011
    m16 = (0b00011 << 11 | 1 << 10 | 0x12).to_bytes(2, "big") + b"\x00\x00"
    assert not (int.from_bytes(nm(m16, "mips", 1)[:2], "big") >> 10) & 1
    blx = (0b1111101 << 25 | 0x123).to_bytes(4, "little")
    assert int.from_bytes(nm(blx, "arm", 0), "little") >> 24 == 0xEB
    tblx = (0b11110 << 11).to_bytes(2, "little") + (0b11101 << 11).to_bytes(2, "little")
    assert int.from_bytes(nm(tblx, "arm", 1)[2:], "little") >> 11 == 0b11111
    other = bytes(range(16))
    assert nm(other, "x86", 0) == other


def test_lifting_is_order_independent_and_endian_symmetric():
    """Regression: SLEIGH context leaked between files and flipped MIPS16 ranges."""
    base = ROOT / "samples/benign/openwrt"
    if not (base / "mips/curl__curl").exists():
        pytest.skip("OpenWrt corpus not downloaded")
    def stats(chip, pkg):
        s = ingest(base / chip / pkg)
        r = lift_sample(s)
        return r.n_insn, r.dropped_bytes / sum(n for _, _, n in s.exec_sections)
    first = stats("mips", "curl__curl")
    stats("mips", "dnsmasq__dnsmasq")
    assert stats("mips", "curl__curl") == first
    be, le = first, stats("mipsel", "curl__curl")
    assert abs(be[0] - le[0]) / max(be[0], le[0]) < 0.10
    assert abs(be[1] - le[1]) < 0.05
