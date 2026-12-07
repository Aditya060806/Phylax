"""Fetch a benign corpus: the same OpenWrt packages for every chip.

Source: downloads.openwrt.org, release 23.05.5 (official router firmware packages).
Every download is checked against the SHA256 in the signed package index.
Archives are unpacked in memory; only regular files that start with the ELF
magic are written out, under names we choose (never the archive's own paths).
Nothing is executed. Run with: python -I scripts/fetch_openwrt.py
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import re
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

RELEASE = "23.05.5"
BASE = f"https://downloads.openwrt.org/releases/{RELEASE}/packages"
UA = {"User-Agent": "phylax-benign-corpus-fetcher/0.1"}
ARCHES = {  # phylax chip -> OpenWrt package architecture
    "mips": "mips_24kc",
    "mipsel": "mipsel_24kc",
    "arm": "arm_arm926ej-s",
    "x86": "i386_pentium4",
    "x86_64": "x86_64",
    "ppc": "powerpc_464fp",
    "aarch64": "aarch64_generic",
}
FEEDS = ["base", "packages"]
# Everyday router software, plus a few network tools that behave a bit like
# malware (scanners, relays, tunnels): realistic "hard" negatives.
PACKAGES = [
    "busybox", "dropbear", "dnsmasq", "uhttpd", "odhcpd-ipv6only", "odhcp6c", "netifd", "procd", "ubus", "ubusd",
    "uci", "fstools", "mtd", "opkg", "ppp", "iwinfo", "jsonfilter", "logd", "rpcd", "usign", "swconfig",
    "ip-full", "iw", "ethtool", "curl", "wget-ssl", "openssl-util", "tcpdump", "nmap", "netcat", "socat",
    "mosquitto-nossl", "lighttpd", "nginx", "haproxy", "openvpn-mbedtls", "wireguard-tools", "avahi-daemon",
    "iperf3", "arp-scan", "hostapd-utils", "nftables-json", "miniupnpd-nftables", "ddns-scripts", "zerotier",
]
MAX_TOTAL = 200 * 1024 * 1024
MAX_PACKAGE = 15 * 1024 * 1024
MAX_MEMBER = 20 * 1024 * 1024


def get(url: str, retries: int = 6) -> bytes:
    for i in range(retries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                return r.read()
        except Exception:
            if i == retries - 1:
                raise
            time.sleep(5 * (i + 1))
    raise RuntimeError("unreachable")


def parse_index(text: str) -> dict[str, dict]:
    out = {}
    for stanza in text.split("\n\n"):
        fields = dict(re.findall(r"^([A-Za-z0-9\-]+): (.*)$", stanza, re.M))
        if "Package" in fields and "Filename" in fields:
            out[fields["Package"]] = fields
    return out


def elf_members(ipk: bytes):
    """Yield (basename, bytes) for ELF files inside an .ipk, without extracting to disk."""
    with tarfile.open(fileobj=io.BytesIO(ipk), mode="r:gz") as outer:
        data = next((m for m in outer.getmembers() if m.name.endswith("data.tar.gz")), None)
        if data is None:
            return
        inner_bytes = outer.extractfile(data).read()
    with tarfile.open(fileobj=io.BytesIO(inner_bytes), mode="r:gz") as inner:
        for m in inner.getmembers():
            if not m.isreg() or m.size < 64 or m.size > MAX_MEMBER:
                continue
            b = inner.extractfile(m).read()
            if b[:4] == b"\x7fELF":
                yield re.sub(r"[^A-Za-z0-9._\-]", "_", Path(m.name).name), b


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples/benign/openwrt")
    ap.add_argument("--downloads", default=".downloads/openwrt")
    ap.add_argument("--limit", type=int, default=0, help="max packages per chip (0 = all)")
    args = ap.parse_args()

    indexes = {}
    for chip, arch in ARCHES.items():
        idx = {}
        for feed in FEEDS:
            idx.update({k: {**v, "_feed": feed} for k, v in parse_index(gzip.decompress(get(f"{BASE}/{arch}/{feed}/Packages.gz")).decode()).items()})
        indexes[chip] = idx
        print(f"index {chip:8s} ({arch}): {len(idx)} packages")

    common = [p for p in PACKAGES if all(p in idx for idx in indexes.values())]
    missing = sorted(set(PACKAGES) - set(common))
    print(f"\n{len(common)} packages present for all chips; not on every chip: {missing}")
    if args.limit:
        common = common[: args.limit]

    total, files = 0, 0
    for chip, arch in ARCHES.items():
        out = Path(args.out) / chip
        dl = Path(args.downloads) / arch
        out.mkdir(parents=True, exist_ok=True)
        dl.mkdir(parents=True, exist_ok=True)
        for pkg in common:
            meta = indexes[chip][pkg]
            size = int(meta.get("Size", 0))
            if size > MAX_PACKAGE:
                print(f"  skip {chip}/{pkg}: {size / 1e6:.1f} MB > per-package cap")
                continue
            if total + size > MAX_TOTAL:
                print(f"\nStopping: the 200 MB cap would be exceeded ({total / 1e6:.1f} MB so far).")
                break
            local = dl / Path(meta["Filename"]).name
            if local.exists():
                blob = local.read_bytes()
            else:
                blob = get(f"{BASE}/{arch}/{meta['_feed']}/{meta['Filename']}")
                local.write_bytes(blob)
            if hashlib.sha256(blob).hexdigest() != meta.get("SHA256sum", ""):
                print(f"  SHA256 MISMATCH {chip}/{pkg}: discarded")
                local.unlink()
                continue
            total += len(blob)
            n = 0
            for name, b in elf_members(blob):
                (out / f"{pkg}__{name}").write_bytes(b)
                n += 1
            files += n
        print(f"{chip:8s} done, {total / 1e6:6.1f} MB downloaded so far, {files} ELF files")
    print(f"\nTotal: {total / 1e6:.1f} MB, {files} ELF files under {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
