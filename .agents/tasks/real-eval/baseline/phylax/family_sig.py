"""Bytes-only family attribution for IoT malware (label QA, never a feature).

MalwareBazaar's family tag is a hint. This module checks it against the sample's
own static markers so the import step can FLAG samples whose content disagrees
with the tag (recorded as evidence, never dropped) and give PS-3 attribution a
documented basis. It reads bytes only: nothing here is ever run, and the result
must never reach the model's feature vector.

The markers are public, long-documented static indicators:
  * Mirai - the busybox applet probe pair, /dev/watchdog, and a credential-table
    token that in real samples is stored XOR-0x22 encoded, so the scan checks both
    the plaintext bytes and their XOR-0x22 form.
  * Gafgyt/Bashlite - its command words (PING/PONG/TCP/UDP/STD/SCANNER/KILLATTK/
    HTTPFLOOD/GETLOCALIP); several must co-occur to attribute.
  * Mozi - the Mozi literal plus its config tags and BitTorrent-DHT tokens (most
    reliable on UNPACKED bytes, since Mozi tampers the UPX header).
  * Tsunami/Kaiten - the IRC command set plus its attack handlers and literals.

Scoring counts distinct markers hit per family; the best family above its
threshold wins, otherwise the verdict is "unclear".
"""
from __future__ import annotations

from dataclasses import dataclass, field

# MalwareBazaar signatures use many aliases for the same family; fold them so a
# verdict can be compared to whatever tag the download carried.
_ALIASES = {
    "mirai": "mirai", "wicked": "mirai", "owari": "mirai", "sora": "mirai",
    "josho": "mirai", "satori": "mirai", "okiru": "mirai", "miori": "mirai",
    "gafgyt": "gafgyt", "bashlite": "gafgyt", "qbot": "gafgyt", "lizkebab": "gafgyt",
    "torlus": "gafgyt", "gayfgt": "gafgyt",
    "mozi": "mozi",
    "tsunami": "tsunami", "kaiten": "tsunami", "ziggy": "tsunami",
}


def _canon(name: str) -> str:
    n = (name or "").strip().lower()
    return _ALIASES.get(n, n)


def _xor(data: bytes, key: int = 0x22) -> bytes:
    """XOR every byte with `key` - Mirai's credential table nets to a 0x22 key."""
    k = key & 0xFF
    return bytes(b ^ k for b in data)


@dataclass
class FamilyVerdict:
    family: str                                        # "" when unclear
    score: int = 0                                     # distinct markers hit
    evidence: list[str] = field(default_factory=list)  # marker labels seen

    @property
    def is_unclear(self) -> bool:
        return not self.family

    def agrees_with(self, tag: str) -> bool:
        """True only when a named family matches the MalwareBazaar tag (aliases folded)."""
        if not self.family:
            return False
        return _canon(self.family) == _canon(tag or "")


# family -> list of (pattern bytes, label). Patterns are plain byte literals; a
# compiled bytes-regex would also work (see _hit).
FAMILY_SIGNATURES: dict[str, list[tuple[bytes, str]]] = {
    "mirai": [
        (b"/bin/busybox ", "busybox-probe"),
        (b": applet not found", "applet-probe"),
        (b"/dev/watchdog", "watchdog"),
        (b"/dev/misc/watchdog", "watchdog-misc"),
        (b"xc3511", "cred-xc3511"),
        (b"vizxv", "cred-vizxv"),
    ],
    "gafgyt": [
        (b"PING", "ping"),
        (b"PONG", "pong"),
        (b"TCP", "tcp"),
        (b"UDP", "udp"),
        (b"STD", "std"),
        (b"SCANNER", "scanner"),
        (b"KILLATTK", "killattk"),
        (b"HTTPFLOOD", "httpflood"),
        (b"GETLOCALIP", "getlocalip"),
    ],
    "mozi": [
        (b"Mozi", "mozi"),
        (b"[ss]", "cfg-ss"),
        (b"[hp]", "cfg-hp"),
        (b"[cpu]", "cfg-cpu"),
        (b"[nd]", "cfg-nd"),
        (b"[count]", "cfg-count"),
        (b"find_node", "dht-find_node"),
        (b"get_peers", "dht-get_peers"),
        (b"info_hash", "dht-info_hash"),
    ],
    "tsunami": [
        (b"PRIVMSG", "privmsg"),
        (b"NICK", "nick"),
        (b"PAN", "pan"),
        (b"GETSPOOFS", "getspoofs"),
        (b"KILLALL", "killall"),
        (b"TSUNAMI", "tsunami"),
        (b"KAITEN", "kaiten"),
    ],
}

# Distinct markers needed to attribute a family. Command-word families need
# several co-occurring words so ordinary strings do not trip them.
_THRESHOLDS = {"mirai": 2, "gafgyt": 3, "mozi": 2, "tsunami": 3}
_DEFAULT_THRESHOLD = 2

# Mirai's credential table is XOR-0x22 encoded, so its markers are scanned over
# the XOR-0x22 view of the data as well as the raw bytes.
_XOR_FAMILIES = {"mirai"}


def _hit(pattern, haystack: bytes) -> bool:
    search = getattr(pattern, "search", None)   # compiled bytes-regex
    if search is not None:
        return search(haystack) is not None
    return pattern in haystack                  # byte literal


def _family_hits(family: str, data: bytes) -> list[str]:
    haystacks = [data]
    if family in _XOR_FAMILIES:
        haystacks.append(_xor(data, 0x22))
    hits: list[str] = []
    seen = set()
    for pattern, label in FAMILY_SIGNATURES[family]:
        if label in seen:
            continue
        if any(_hit(pattern, h) for h in haystacks):
            hits.append(label)
            seen.add(label)
    return hits


def verify(data: bytes) -> FamilyVerdict:
    """Attribute `data` to a family by its static markers, or return an unclear
    verdict. The best family whose distinct-marker count meets its threshold wins."""
    data = bytes(data or b"")
    scored = [(fam, _family_hits(fam, data)) for fam in FAMILY_SIGNATURES]

    best = None
    for fam, hits in scored:
        if len(hits) >= _THRESHOLDS.get(fam, _DEFAULT_THRESHOLD):
            if best is None or len(hits) > len(best[1]):
                best = (fam, hits)
    if best is not None:
        fam, hits = best
        return FamilyVerdict(family=fam, score=len(hits), evidence=hits)

    # below every threshold: record the strongest weak candidate for the QA log
    fam, hits = max(scored, key=lambda t: len(t[1]))
    evidence = [f"{fam}:{lbl}" for lbl in hits] if hits else []
    return FamilyVerdict(family="", score=len(hits), evidence=evidence)
