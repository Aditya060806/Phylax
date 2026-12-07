from phylax import family_sig
from phylax.family_sig import verify, _xor


def _pad(n: int = 64) -> bytes:
    """Filler with a fixed +37 step, so it can never contain a multi-byte marker."""
    return bytes((i * 37 + 11) % 256 for i in range(n))


def test_mirai_detected_including_xor_table():
    buf = (_pad() + b"/bin/busybox MIRAI: applet not found" + _pad()
           + b"/dev/watchdog" + _pad()
           + _xor(b"xc3511", 0x22) + _pad())              # credential token stored XOR-0x22
    v = verify(buf)
    assert v.family == "mirai" and v.score >= 2 and v.evidence
    assert "cred-xc3511" in v.evidence                    # recovered only from the XOR view


def test_gafgyt_requires_cooccurring_commands():
    buf = _pad() + b"PING" + _pad() + b"PONG" + _pad() + b"SCANNER" + _pad() + b"TCP" + _pad() + b"UDP"
    v = verify(buf)
    assert v.family == "gafgyt" and v.score >= 3


def test_mozi_detected():
    buf = _pad() + b"Mozi.m" + _pad() + b"[ss]" + _pad() + b"[cpu]" + _pad() + b"find_node" + _pad() + b"info_hash"
    v = verify(buf)
    assert v.family == "mozi" and v.evidence


def test_tsunami_detected():
    buf = _pad() + b"PRIVMSG" + _pad() + b"NICK" + _pad() + b"GETSPOOFS" + _pad() + b"KILLALL" + _pad() + b"TSUNAMI"
    v = verify(buf)
    assert v.family == "tsunami" and v.score >= 3


def test_benign_buffer_is_unclear():
    buf = b"GCC: (GNU) 9.3\x00/lib/ld-linux.so.3\x00printf\x00malloc\x00hello world\x00" + _pad(256)
    v = verify(buf)
    assert v.is_unclear and v.family == ""


def test_cross_family_not_misattributed():
    gafgyt = _pad() + b"PING" + _pad() + b"PONG" + _pad() + b"SCANNER" + _pad() + b"KILLATTK"
    v = verify(gafgyt)
    assert v.family == "gafgyt"
    assert v.family != "mirai" and v.family != "mozi" and v.family != "tsunami"


def test_agrees_with_flags_tag_mismatch():
    mozi = verify(_pad() + b"Mozi.m" + _pad() + b"[ss]" + _pad() + b"find_node")
    assert mozi.family == "mozi"
    assert mozi.agrees_with("mozi") is True
    assert mozi.agrees_with("Mozi") is True               # case-folded
    assert mozi.agrees_with("mirai") is False             # mismatch flagged

    gafgyt = verify(_pad() + b"PING" + _pad() + b"PONG" + _pad() + b"TCP" + _pad() + b"SCANNER")
    assert gafgyt.family == "gafgyt"
    assert gafgyt.agrees_with("bashlite") is True         # alias folds to gafgyt


def test_unclear_verdict_never_agrees():
    v = verify(b"nothing to see here " + _pad(128))
    assert v.is_unclear
    assert v.agrees_with("mirai") is False
    assert v.agrees_with("") is False
