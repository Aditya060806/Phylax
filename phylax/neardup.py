"""Near-duplicate grouping with TLSH digests (as published by MalwareBazaar).

Botnets are rebuilt constantly: the same Mirai source compiled with a new C2
address gives a new SHA256 but nearly the same file. If two such builds land on
opposite sides of a train/test split, the test measures memory, not detection.
So samples are clustered by TLSH distance, and the cluster id becomes the
manifest's `package` (the grouping key every split respects).

Pure numpy, no extra dependency. The distance follows the reference TLSH
implementation (header: checksum, log-length, two quartile ratios; body: 128
2-bit buckets, a 3-step difference costing 6). Distance 0 = identical buckets;
TLSH's authors treat <= ~30 as "very similar", <= ~100 as related.
"""
from __future__ import annotations

import math

import numpy as np

NEAR = 30  # default clustering threshold


def _swap(b: int) -> int:
    return ((b & 0x0F) << 4) | (b >> 4)


def parse(digest: str):
    """(checksum, lvalue, q1, q2, body[128]) or None for a missing/odd digest."""
    d = (digest or "").strip().upper()
    if d.startswith("T1"):
        d = d[2:]
    if len(d) != 70:
        return None
    try:
        raw = bytes.fromhex(d)
    except ValueError:
        return None
    checksum, lvalue, q = _swap(raw[0]), _swap(raw[1]), _swap(raw[2])
    body = np.frombuffer(raw[3:], dtype=np.uint8)
    bits = np.stack([(body >> s) & 3 for s in (6, 4, 2, 0)], axis=1).ravel()
    return checksum, lvalue, q & 0x0F, q >> 4, bits


def _mod_diff(a, b, r):
    d = np.abs(a - b)
    return np.minimum(d, r - d)


def distances(digests: list[str]) -> np.ndarray:
    """Pairwise TLSH distance matrix. Unparseable digests get distance 10**6."""
    parsed = [parse(x) for x in digests]
    n = len(parsed)
    ok = np.array([p is not None for p in parsed])
    hdr = np.array([p[:4] if p is not None else (0, 0, 0, 0) for p in parsed], dtype=np.int64)
    body = np.array([p[4] if p is not None else np.zeros(128, np.uint8) for p in parsed], dtype=np.int16)
    out = np.empty((n, n), dtype=np.int64)
    for i in range(n):
        dh = (hdr[i, 0] != hdr[:, 0]).astype(np.int64)                 # checksum
        ld = _mod_diff(hdr[i, 1], hdr[:, 1], 256)                       # log length
        dh += np.where(ld <= 1, ld, ld * 12)
        for k in (2, 3):                                                # quartile ratios
            qd = _mod_diff(hdr[i, k], hdr[:, k], 16)
            dh += np.where(qd <= 1, qd, (qd - 1) * 12)
        bd = np.abs(body - body[i])
        dh += np.where(bd == 3, 6, bd).sum(axis=1)
        out[i] = dh
    bad = ~ok
    out[bad, :] = 10**6
    out[:, bad] = 10**6
    np.fill_diagonal(out, 0)
    return out


def cluster(digests: list[str], threshold: int = NEAR) -> list[int]:
    """Single-linkage clusters at `threshold` (union-find). Returns a cluster id per
    input; samples without a usable digest each get their own cluster."""
    n = len(digests)
    if n == 0:
        return []
    D = distances(digests)
    parent = list(range(n))

    def find(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    ii, jj = np.nonzero(np.triu(D <= threshold, k=1))
    for a, b in zip(ii.tolist(), jj.tolist()):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra
    roots = {}
    return [roots.setdefault(find(i), len(roots)) for i in range(n)]


# --- digest generation -------------------------------------------------------
# MalwareBazaar publishes a TLSH digest per sample, but the venv has no `tlsh`
# library and (once a sample is unpacked) the published digest no longer matches
# the content we group on. So `digest()` computes a TLSH digest ourselves, in the
# exact layout parse()/distances() already read. Grouping only ever compares our
# own digests, so what matters is internal consistency: identical bytes give the
# same digest, a one-byte change a tiny distance, unrelated files a large one.
#
# Standard TLSH (128-bucket / 70-hex "T1" body): a 5-byte window slides over the
# data; each position hashes six byte-triplets (Pearson table, salts 2/3/5/7/11/13)
# into 128 buckets; the bucket counts are quantised to 2 bits each against their
# own quartiles; the header carries a rolling checksum, a log-length byte and the
# two quartile ratios. Buckets whose Pearson value lands >= 128 are discarded, as
# in the reference 128-bucket build.

# Pearson sample table from the reference TLSH implementation.
_V_TABLE = (
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163,
    14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
    110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222,
    25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
    97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248,
    174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
    132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219,
    119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
    138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
    125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123,
    118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
    27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203,
    233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
    140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120,
    51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209,
)
_V = np.array(_V_TABLE, dtype=np.uint8)
_MIN_LEN = 50       # reference TLSH refuses shorter inputs
_EFF_BUCKETS = 128


def _l_capturing(n: int) -> int:
    """TLSH's log-length byte: a bucketed log of the input length."""
    if n <= 656:
        i = int(math.log(n) / 0.4054651)
    elif n <= 3199:
        i = int(math.log(n) / 0.26236426 - 8.72777)
    else:
        i = int(math.log(n) / 0.09531018 - 62.5472)
    return i & 0xFF


def digest(data: bytes) -> str | None:
    """A reference-layout TLSH digest for `data`, or None when the input is too
    short or too uniform to hash (< ~50 bytes, or no bucket spread)."""
    if data is None:
        return None
    arr = np.frombuffer(bytes(data), dtype=np.uint8)
    n = int(arr.size)
    if n < _MIN_LEN:
        return None

    # five-byte sliding window: s0 newest .. s4 oldest, aligned per position
    s0, s1, s2, s3, s4 = arr[4:], arr[3:n - 1], arr[2:n - 2], arr[1:n - 3], arr[0:n - 4]

    def _bucket(salt: int, a, b, c) -> np.ndarray:
        idx = _V[_V[_V[_V[salt] ^ a] ^ b] ^ c]
        return np.bincount(idx.astype(np.int64), minlength=256)

    acc = (_bucket(2, s0, s1, s2) + _bucket(3, s0, s1, s3) + _bucket(5, s0, s2, s3)
           + _bucket(7, s0, s1, s4) + _bucket(11, s0, s2, s4) + _bucket(13, s0, s3, s4))
    a_bucket = acc[:_EFF_BUCKETS]

    srt = np.sort(a_bucket)
    q1 = int(srt[_EFF_BUCKETS // 4 - 1])              # 25th percentile count (index 31)
    q2 = int(srt[_EFF_BUCKETS // 2 - 1])              # median (index 63)
    q3 = int(srt[_EFF_BUCKETS - _EFF_BUCKETS // 4 - 1])  # 75th percentile (index 95)
    if q3 == 0:
        return None

    codes = np.zeros(_EFF_BUCKETS, dtype=np.int32)
    codes[a_bucket > q1] = 1
    codes[a_bucket > q2] = 2
    codes[a_bucket > q3] = 3
    # pack so parse()'s (6,4,2,0) extraction recovers bucket 0,1,2,3 within each byte
    c = codes.reshape(_EFF_BUCKETS // 4, 4)
    body = ((c[:, 0] << 6) | (c[:, 1] << 4) | (c[:, 2] << 2) | c[:, 3]).astype(np.uint8).tobytes()

    # rolling one-byte checksum (Pearson feedback, salt 1)
    pre = _V[_V[_V[np.uint8(1)] ^ s0] ^ s1]
    vt = _V.tolist()
    cs = 0
    for x in pre.tolist():
        cs = vt[x ^ cs]

    lvalue = _l_capturing(n)
    q1ratio = int((q1 * 100.0) / q3) % 16
    q2ratio = int((q2 * 100.0) / q3) % 16
    qbyte = ((q2ratio & 0x0F) << 4) | (q1ratio & 0x0F)

    header = bytes([_swap(cs & 0xFF), _swap(lvalue & 0xFF), _swap(qbyte & 0xFF)])
    return "T1" + (header + body).hex().upper()
