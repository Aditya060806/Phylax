"""Pack clean programs with UPX exactly the way the packed malware was packed.

    python -I scripts/pack_benign.py

Every packed malicious row in data/manifest.csv gets one clean twin on the
same chip with the same UPX recipe (scripts/upx_recipe.py): the same UPX
release, compression method and level, the same tampering with the same
replaced magic, the same "$Id"/banner state and the same number of b"UPX!"
left. Per chip, the packed clean files then show exactly the recipes the
packed malware shows, so none of those headers says anything about the label.

For each packed malware file:
  1. read its recipe from its bytes
  2. choose the UPX release (tools/upx/<version>/upx.exe, scripts/fetch_upx.py):
     the one its "$Id" names; without "$Id", the release whose loader (l_info
     size and checksum) is identical to the malware's, else the release of the
     same family (same l_info version) shown by "$Id" on that chip whose loader
     comes closest (same b"UPX!" count after the edits, then nearest size).
     Method and level come from the PackHeader, wherever it is in the file, or
     from a sample on the same chip with the identical loader.
  3. choose an unpacked static clean program on the same chip, nearest in size
     to the malware's unpacked size; each program is packed at most once, and
     the rarest releases choose first
  4. pack it (upx --<method> -<level>), check `upx -d` gives the program back,
     then edit the packed bytes to the malware's recipe:
       magic replaced  the l_info magic and every b"UPX!" in the last 128 bytes
                       (end-of-blocks marker, PackHeader) -> the malware's value
       p_info zeroed   file size and block size -> 0
       no PackHeader   zeroed when the malware file is cut short; when the
                       malware has zero bytes after its PackHeader instead, the
                       same number of zero bytes is appended
       "$Id", banner   zeroed when the malware has none ("$Info: " is kept when
                       the malware keeps it)
       b"UPX!" count   when the malware has fewer (tail cut off, or more copies
                       replaced), the last extra copies are zeroed or replaced
  5. check the edited file shows the malware's recipe, is detected as the
     malware is, and, when the recipe keeps the PackHeader, that repair_upx()
     followed by `upx -d` gives the program back. When the recipe or a round
     trip comes out wrong (some UPX releases cannot unpack what they packed
     for some programs), the next nearest program is tried; when only the
     b"UPX!" count differs, up to 4 programs are tried and the closest kept.

Truncation is a capture artefact and is NOT reproduced: a twin is never cut
short. Writes samples/benign/upx/<chip>/<program>__upx, the sidecar
samples/benign/upx/recipes.json and reports/upx_roundtrip.md. Only clean
programs are packed; the only program started is upx, which compresses and
decompresses files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from phylax import dataset, packing  # noqa: E402
from scratch import project_scratch  # noqa: E402

import upx_recipe as ur  # noqa: E402

MANIFEST = ROOT / "data" / "manifest.csv"
OUT = ROOT / "samples" / "benign" / "upx"
SIDECAR = OUT / "recipes.json"
REPORT = ROOT / "reports" / "upx_roundtrip.md"
TOOLS = ROOT / "tools" / "upx"
UPX = packing.MAGIC
# PackHeader method -> the upx option that selects it (UPX picks the _LE32/_8/_LE16 variant per chip)
METHOD_FLAG = {2: "--nrv2b", 3: "--nrv2b", 4: "--nrv2b", 5: "--nrv2d", 6: "--nrv2d", 7: "--nrv2d",
               8: "--nrv2e", 9: "--nrv2e", 10: "--nrv2e", 14: "--lzma"}
FLAGS = ["--nrv2b", "--nrv2d", "--nrv2e", "--lzma"]
TRIES = 4        # programs tried per recipe when only the b"UPX!" count differs
PROBE_FAILS = 3  # probe programs a release may fail on before it is skipped as a candidate


def vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def level_flag(level: int) -> str:
    return "--best" if level >= 10 else f"-{level}"


def run_upx(version: str, args: list[str]) -> tuple[bool, str]:
    exe = TOOLS / version / "upx.exe"
    try:
        r = subprocess.run([str(exe), *args], capture_output=True, text=True, timeout=1800)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    msg = (r.stderr or r.stdout).strip().splitlines()
    return r.returncode == 0, (msg[-1] if msg else f"exit code {r.returncode}")


class Upx:
    """Runs upx in a scratch directory and remembers every result."""

    def __init__(self, tmp: Path):
        self.tmp, self.n = tmp, 0
        self.packed: dict[tuple, bytes | None] = {}
        self.failed: dict[tuple, str] = {}

    def pack(self, version: str, flags: list[str], row: dataset.Row) -> bytes | None:
        key = (version, tuple(flags), row.sha256)
        if key not in self.packed:
            self.n += 1
            out = self.tmp / f"p{self.n}"
            ok, msg = run_upx(version, [*flags, "-q", "-o", str(out), str(ROOT / row.path)])
            self.packed[key] = out.read_bytes() if ok and out.exists() else None
            if self.packed[key] is None:
                self.failed[key] = msg
            out.unlink(missing_ok=True)
        return self.packed[key]

    def unpack(self, version: str, data: bytes) -> bytes | None:
        self.n += 1
        src, dst = self.tmp / f"u{self.n}", self.tmp / f"u{self.n}.out"
        src.write_bytes(data)
        ok, _ = run_upx(version, ["-d", "-q", "-o", str(dst), str(src)])
        res = dst.read_bytes() if ok and dst.exists() else None
        src.unlink(missing_ok=True)
        dst.unlink(missing_ok=True)
        return res


def apply(raw: bytes, rec: dict) -> tuple[bytes, list[str]]:
    """Edit a freshly packed file so it shows the malware recipe `rec`."""
    info = packing.detect(raw)
    li, ph = info.l_info, info.pack_header
    if ph is None:
        ph = ur.pack_header_anywhere(raw, UPX, raw[li + 10], raw[li + 11])
    out, edits = bytearray(raw), []
    if rec["id_version"] == "none":
        spans = [m.span() for m in ur.ID.finditer(raw)]
        for a, b in spans:
            out[a:b] = bytes(b - a)
        if spans:
            edits.append('"$Id" zeroed')
    if not rec["banner"]:
        spans = []
        for m in ur.INFO.finditer(raw):
            a = m.start() + len(b"$Info: ") if rec["info_prefix"] and raw.startswith(b"$Info: ", m.start()) else m.start()
            spans.append((a, m.end()))
        for a, b in spans:
            out[a:b] = bytes(b - a)
        if spans:
            edits.append('banner zeroed (keeping "$Info: ")' if rec["info_prefix"] else '"$Info" banner zeroed')
    magic = bytes.fromhex(rec["magic"])
    if magic != UPX:
        out[li + 4: li + 8] = magic
        k = out.find(UPX, len(out) - packing.TAIL)
        while k >= 0:
            out[k: k + 4] = magic
            k = out.find(UPX, k + 4)
        edits.append(f"magic -> {rec['magic']} at l_info and in the last {packing.TAIL} bytes")
    if rec["p_info_zeroed"]:
        struct.pack_into((">" if raw[5] == 2 else "<") + "II", out, li + 16, 0, 0)
        edits.append("p_info sizes zeroed")
    if not rec["ph_present"]:
        if rec["zero_tail"]:
            out += bytes(rec["zero_tail"])
            edits.append(f"{rec['zero_tail']} zero bytes appended after the PackHeader")
        else:
            out[ph:] = bytes(len(out) - ph)
            edits.append("PackHeader zeroed")
    if magic != UPX or (not rec["ph_present"] and not rec["zero_tail"]):
        fill, n = (magic if magic != UPX else bytes(4)), 0
        while out.count(UPX) > rec["upx_count"]:
            k = out.rfind(UPX)
            if k == li + 4:
                break
            out[k: k + 4] = fill
            n += 1
        if n:
            edits.append(f"{n} more b'UPX!' {'zeroed' if fill == bytes(4) else 'replaced'}")
    return bytes(out), edits


def mismatches(raw: bytes, rec: dict) -> tuple[list[str], list[str]]:
    """(recipe fields that differ, other compared fields that differ) between a twin and its malware."""
    f = ur.fields(raw)
    diff = [k for k in ur.FIELDS if f[k] != rec[k]]
    show = [f"{k} {f[k]!r} vs {rec[k]!r}" for k in diff]
    return [s for k, s in zip(diff, show) if k in ur.RECIPE], [s for k, s in zip(diff, show) if k not in ur.RECIPE]


def plan(rec: dict, chip_recs: list[dict], family: dict[int, list[str]], default_level: dict[str, int],
         upx: Upx, probes: list[dataset.Row]) -> dict:
    """UPX release, method flag and level for one malware recipe, and why."""
    method = rec["ph_method"] if rec["ph_present"] else rec["ph_any_method"]
    level = rec["ph_level"] if rec["ph_present"] else rec["ph_any_level"]
    twins = [o for o in chip_recs if o is not rec and (o["lver"], o["lfmt"], o["lsize"], o["l_checksum"])
             == (rec["lver"], rec["lfmt"], rec["lsize"], rec["l_checksum"])]
    how_method = "its PackHeader" if method is not None else None
    if method is None:
        for o in twins:
            m = o["ph_method"] if o["ph_present"] else o["ph_any_method"]
            if m not in (None, "none"):
                method = m
                level = o["ph_level"] if o["ph_present"] else o["ph_any_level"]
                how_method = f"PackHeader of {o['sha256'][:12]} (identical loader)"
                break
    versions, basis, how = None, None, None
    if rec["id_version"] != "none":
        versions, basis, how = [rec["id_version"]], "$Id", '"$Id"'
    else:
        for o in twins:
            if o["id_version"] != "none":
                versions, basis = [o["id_version"]], "identical loader"
                how = f"identical loader to {o['sha256'][:12]} ($Id {o['id_version']})"
                break
    if versions and method is not None:
        return {"version": versions[0], "flag": METHOD_FLAG[method], "level": level,
                "basis": basis, "how": how, "how_method": how_method}
    own = Counter(o["id_version"] for o in chip_recs if o["id_version"] != "none" and o["lver"] == rec["lver"])
    flags = [METHOD_FLAG[method]] if method is not None else FLAGS
    best = None
    for v in versions or family[rec["lver"]]:
        for fl in flags:
            lv = level if level is not None else default_level[fl]
            out, fails = None, 0
            for p in probes:
                out = upx.pack(v, [fl, level_flag(lv)], p)
                if out is not None:
                    break
                fails += 1
                if fails >= PROBE_FAILS:
                    break
            if out is None:
                continue
            pf = ur.fields(out)
            exact = (pf["lsize"], pf["l_checksum"]) == (rec["lsize"], rec["l_checksum"])
            count_ok = ur.fields(apply(out, rec)[0])["upx_count"] == rec["upx_count"]
            score = (not exact, v not in own, not count_ok, abs(pf["lsize"] - rec["lsize"]), -own[v], vkey(v), fl)
            if best is None or score < best[0]:
                best = (score, v, fl, lv, pf["lsize"], exact)
    if best is None:
        raise SystemExit(f"no UPX release packs any probe program for {rec['chip']} {rec['sha256'][:12]}")
    _, v, fl, lv, lsize, exact = best
    if basis is None:
        basis = "identical loader" if exact else "nearest loader"
        how = ("identical loader (l_info size and checksum)" if exact else
               f"nearest loader on {rec['chip']}: l_info size {lsize} vs {rec['lsize']}")
    if how_method is None:
        how_method = (f"identical loader with {fl}" if exact else f"nearest loader: {fl}") + \
            f", level {lv} (most common for {fl})"
    return {"version": v, "flag": fl, "level": lv, "basis": basis, "how": how, "how_method": how_method}


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    rows = dataset.read_manifest(MANIFEST)
    by_path = {r.path: r for r in rows}
    old = [p for p in OUT.rglob("*__upx") if b"$Id: UPX 5.31" in p.read_bytes()]
    if old:
        sys.exit(f"{len(old)} UPX 5.31 copies still under {OUT.relative_to(ROOT)}: run scripts/retire_upx531.py first")

    recs = []
    for r in rows:
        if r.label != "malicious" or r.packed not in ("upx", "upx-tampered"):
            continue
        f = ur.fields((ROOT / r.path).read_bytes())
        unp = by_path.get(r.path[: -len(".bin.locked")] + "__unpacked.bin.locked") if r.path.endswith(".bin.locked") else None
        f.update(sha256=r.sha256, path=r.path, chip=r.chip, family=r.family, packed=r.packed,
                 unpacked_size=unp.size if unp else None)
        recs.append(f)
    family: dict[int, list[str]] = defaultdict(list)
    for f in recs:
        if f["id_version"] != "none" and f["id_version"] not in family[f["lver"]]:
            family[f["lver"]].append(f["id_version"])
    for v in family.values():
        v.sort(key=vkey)
    # level for a method when the malware's PackHeader is gone: the one most packed malware uses with it
    levels: dict[str, Counter] = defaultdict(Counter)
    for f in recs:
        m, lv = (f["ph_method"], f["ph_level"]) if f["ph_present"] else (f["ph_any_method"], f["ph_any_level"])
        if m in METHOD_FLAG:
            levels[METHOD_FLAG[m]][lv] += 1
    default_level = {fl: max(levels[fl].items(), key=lambda t: (t[1], t[0]))[0] if levels[fl] else 9 for fl in FLAGS}
    missing = sorted({v for vs in family.values() for v in vs if not (TOOLS / v / "upx.exe").exists()})
    if missing:
        sys.exit(f"UPX releases missing under {TOOLS.relative_to(ROOT)}: {missing}; run scripts/fetch_upx.py")

    clean = defaultdict(list)
    for r in rows:
        if r.label == "benign" and r.linkage == "static" and r.packed == "none":
            clean[r.chip].append(r)
    for c in clean.values():
        c.sort(key=lambda r: (r.size, r.path))

    results, problems = [], []
    with project_scratch("pack-") as tmp:
        upx = Upx(Path(tmp))
        for chip in sorted({f["chip"] for f in recs}):
            chip_recs = sorted((f for f in recs if f["chip"] == chip), key=lambda f: f["sha256"])
            known = [f for f in chip_recs if f["unpacked_size"] or f["p_filesize"] or f["u_file_size"]]
            ratio = statistics.median((f["unpacked_size"] or f["p_filesize"] or f["u_file_size"]) / max(f["load_end"], f["size"])
                                      for f in known)
            for f in chip_recs:
                f["target"] = (f["unpacked_size"] or f["p_filesize"] or f["u_file_size"]
                               or round(max(f["load_end"], f["size"]) * ratio))
                f["plan"] = plan(f, chip_recs, family, default_level, upx, clean[chip])
            same = Counter(f["plan"]["version"] for f in chip_recs)
            used: set[str] = set()
            for f in sorted(chip_recs, key=lambda f: (same[f["plan"]["version"]], vkey(f["plan"]["version"]),
                                                     -f["target"], f["sha256"])):
                pl = f["plan"]
                flags = [pl["flag"], level_flag(pl["level"])]
                cands = sorted((r for r in clean[chip] if r.sha256 not in used),
                               key=lambda r: (abs(math.log(r.size / f["target"])), r.size, r.path))
                best, soft_tries, passed_over = None, 0, []
                for r in cands:
                    raw = upx.pack(pl["version"], flags, r)
                    if raw is None:
                        passed_over.append(f"{Path(r.path).name}: upx could not pack it "
                                           f"({upx.failed[(pl['version'], tuple(flags), r.sha256)]})")
                        continue
                    edited, edits = apply(raw, f)
                    hard, soft = mismatches(edited, f)
                    orig = (ROOT / r.path).read_bytes()
                    plain = upx.unpack(pl["version"], raw) == orig
                    repaired = None
                    if f["ph_present"]:
                        repaired = upx.unpack(pl["version"], packing.repair_upx(edited) or edited) == orig
                    score = (len(hard), (not plain) + (repaired is False), len(soft))
                    why = (["recipe differs"] if hard else []) + (["`upx -d` fails"] if not plain else []) + \
                        (["repair + `upx -d` fails"] if repaired is False else []) + soft
                    if why:
                        passed_over.append(f"{Path(r.path).name}: {', '.join(why)}")
                    if best is None or score < best[0]:
                        best = (score, r, edited, hard, soft, edits, plain, repaired)
                    if score == (0, 0, 0):
                        break
                    if score[:2] == (0, 0):  # recipe and round trips right; only the b"UPX!" count differs
                        soft_tries += 1
                        if soft_tries >= TRIES:
                            break
                if best is None:
                    problems.append(f"{chip} {f['sha256'][:12]}: UPX {pl['version']} packed none of the clean programs")
                    continue
                _, r, edited, miss, soft, edits, plain, repaired = best
                used.add(r.sha256)
                passed_over = [s for s in passed_over if not s.startswith(Path(r.path).name + ":")]
                got = packing.detect(edited).packer
                res = {
                    "file": f"samples/benign/upx/{chip}/{Path(r.path).name}__upx",
                    "sha256": hashlib.sha256(edited).hexdigest(), "chip": chip, "size": len(edited),
                    "program": {"path": r.path, "sha256": r.sha256, "size": r.size},
                    "mirrors": {"sha256": f["sha256"], "path": f["path"], "family": f["family"], "size": f["size"],
                                "unpacked_size": f["target"], "packed": f["packed"], "truncated": f["truncated"],
                                "load_end": f["load_end"]},
                    "upx": pl["version"], "flags": flags, "release_basis": pl["basis"], "release_from": pl["how"],
                    "method_from": pl["how_method"],
                    "edits": edits, "intended_packer": f["packed"], "detected": got,
                    "recipe": {k: f[k] for k in ur.FIELDS}, "mismatches": miss, "other_differences": soft,
                    "loader": {"lsize": ur.fields(edited)["lsize"], "malware_lsize": f["lsize"]},
                    "plain_roundtrip": plain, "repaired_roundtrip": repaired,
                    "closer_programs_passed_over": passed_over,
                }
                results.append((res, edited))
                tag = f"{chip} {f['sha256'][:12]}"
                if miss:
                    problems.append(f"{tag}: recipe differs: {'; '.join(miss)}")
                if got != f["packed"]:
                    problems.append(f"{tag}: detected as {got}, malware is {f['packed']}")
                if not plain:
                    problems.append(f"{tag}: `upx -d` does not give {Path(r.path).name} back from the packed file")
                if repaired is False:
                    problems.append(f"{tag}: repair_upx() + `upx -d` do not give {Path(r.path).name} back")
                print(f"{chip:8s} {f['sha256'][:12]} {f['family']:8s} {f['packed']:12s} UPX {pl['version']} "
                      f"{' '.join(flags):14s} <- {Path(r.path).name[:34]:34s} {got:12s} "
                      f"plain {'ok' if plain else 'FAIL'} "
                      f"repaired {'-' if repaired is None else 'ok' if repaired else 'FAIL'}"
                      f"{'  MISMATCH ' + '; '.join(miss) if miss else ''}{'  differs: ' + '; '.join(soft) if soft else ''}")

    # write: never change a file the manifest lists, never leave a stale output behind
    listed = {r.sha256 for r in rows}
    new = {ROOT / res["file"] for res, _ in results}
    for res, data in results:
        dst = ROOT / res["file"]
        if dst.exists() and dst.read_bytes() != data and hashlib.sha256(dst.read_bytes()).hexdigest() in listed:
            problems.append(f"{res['file']}: the manifest lists the existing file, which differs; not overwritten")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
    # outputs of an earlier run that this run no longer produces: removed unless the manifest lists them
    ours = {ROOT / x["file"] for x in json.loads(SIDECAR.read_text(encoding="utf-8"))} if SIDECAR.exists() else set()
    for p in sorted(OUT.rglob("*__upx")):
        if p in new:
            continue
        if p in ours and hashlib.sha256(p.read_bytes()).hexdigest() not in listed:
            p.unlink()
            print(f"removed {p.relative_to(ROOT)}: an earlier output of this script that this run does not produce")
        else:
            problems.append(f"{p.relative_to(ROOT)}: not produced by this run (remove it before `phylax manifest add`)")
    SIDECAR.write_text(json.dumps([res for res, _ in results], indent=1) + "\n", encoding="utf-8")
    report(results, recs, problems)
    want = Counter(f["chip"] for f in recs)
    have = Counter(res["chip"] for res, _ in results)
    print("\npacked clean / packed malware per chip: " + ", ".join(f"{c} {have[c]}/{want[c]}" for c in sorted(want)))
    for p in problems:
        print(f"  PROBLEM {p}")
    return 0 if not problems and have == want else 1


def report(results: list, recs: list[dict], problems: list[str]) -> None:
    by = defaultdict(list)
    for res, _ in results:
        by[res["chip"]].append(res)
    want = Counter(f["chip"] for f in recs)
    lines = [
        "# UPX recipe mirror: clean twins of the packed malware", "",
        "Written by `scripts/pack_benign.py`. Each packed malware file has one clean twin on the same chip, "
        "packed with the same official UPX release, method and level and edited to the same tampering, magic, "
        '`$Id`/banner state and `UPX!` count (recipe fields in `scripts/upx_recipe.py`). '
        "*Plain unpack* checks that `upx -d` on the untampered packed file gives the program back (same SHA256); "
        "*repaired unpack* checks that `repair_upx()` and `upx -d` give it back from the edited twin, for recipes "
        "that keep the PackHeader. Recipes without a PackHeader at the end of the file cannot be repaired, like "
        "their malware originals.", "",
        "| chip | packed malware | clean twins | same recipe | same `UPX!` count | detected as the malware "
        "| plain unpack exact | keep the PackHeader | repaired unpack exact | no PackHeader (not repairable) |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    tot = Counter()
    for ch in sorted(want):
        xs = by[ch]
        row = Counter(n=len(xs), same=sum(not x["mismatches"] for x in xs),
                      count=sum(not any(s.startswith("upx_count") for s in x["other_differences"]) for x in xs),
                      det=sum(x["detected"] == x["intended_packer"] for x in xs),
                      plain=sum(x["plain_roundtrip"] for x in xs),
                      keep=sum(x["repaired_roundtrip"] is not None for x in xs),
                      rep=sum(bool(x["repaired_roundtrip"]) for x in xs),
                      gone=sum(x["repaired_roundtrip"] is None for x in xs), want=want[ch])
        tot.update(row)
        lines.append(f"| {ch} | {row['want']} | {row['n']} | {row['same']} | {row['count']} | {row['det']} | "
                     f"{row['plain']} | {row['keep']} | {row['rep']} | {row['gone']} |")
    lines.append(f"| **total** | {tot['want']} | {tot['n']} | {tot['same']} | {tot['count']} | {tot['det']} | "
                 f"{tot['plain']} | {tot['keep']} | {tot['rep']} | {tot['gone']} |")
    rel = Counter((x["upx"], x["release_basis"]) for xs in by.values() for x in xs)
    lines += ["", "UPX release per twin, and what chose it:", ""]
    lines += [f"- UPX {v}: {n} ({how})" for (v, how), n in sorted(rel.items(), key=lambda t: (vkey(t[0][0]), t[0][1]))]
    lines += ["", "## Twins", "",
              "| chip | malware | family | malware recipe | UPX | options | clean program | edits | residual |",
              "|---|---|---|---|---|---|---|---|---|"]
    for ch in sorted(by):
        for x in sorted(by[ch], key=lambda x: x["mirrors"]["sha256"]):
            rc, m = x["recipe"], x["mirrors"]
            desc = (f"{rc['id_version']}, l_info v{rc['lver']}, PH {rc['ph_method']}/{rc['ph_level']}, "
                    f"magic {rc['magic']}, p_info zeroed {rc['p_info_zeroed']}, banner {rc['banner']}, UPX! x{rc['upx_count']}")
            resid = []
            if m["truncated"]:
                resid.append(f"malware cut short: {m['size']:,} of {m['load_end']:,} bytes; twin complete")
            if x["loader"]["lsize"] != x["loader"]["malware_lsize"]:
                resid.append(f"loader size {x['loader']['lsize']} vs {x['loader']['malware_lsize']}")
            if x["mismatches"]:
                resid.append("RECIPE DIFFERS: " + "; ".join(x["mismatches"]))
            if x["other_differences"]:
                resid.append("; ".join(x["other_differences"]))
            lines.append(f"| {ch} | {m['sha256'][:12]} | {m['family']} | {desc} | {x['upx']} | {' '.join(x['flags'])} | "
                         f"{Path(x['program']['path']).name} | {'; '.join(x['edits']) or '-'} | {'; '.join(resid) or '-'} |")
    over = [(ch, x) for ch in sorted(by) for x in sorted(by[ch], key=lambda x: x["mirrors"]["sha256"])
            if x["closer_programs_passed_over"]]
    if over:
        lines += ["", "## Closer programs passed over", "",
                  "Programs nearer in size to the malware that were not used for its twin, and why:", ""]
        for ch, x in over:
            why = Counter(s.split(": ", 1)[1].split(" (")[0] for s in x["closer_programs_passed_over"])
            lines.append(f"- {ch} {x['mirrors']['sha256'][:12]} (UPX {x['upx']} {' '.join(x['flags'])}): "
                         + ", ".join(f"{n} {w}" for w, n in sorted(why.items())))
    if problems:
        lines += ["", "## Problems", ""] + [f"- {p}" for p in problems]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
