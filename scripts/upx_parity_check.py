"""Can UPX headers tell packed clean files from packed malware?  (read-only)

    python -I scripts/upx_parity_check.py

Reads every packed row of data/manifest.csv (packed clean files, now the
upx-mirror twins from scripts/pack_benign.py, and packed malware) and takes
from each file the UPX fields of scripts/upx_recipe.py: "$Id" version and
copyright years, banner, l_info version/format, PackHeader present/method/
level, magic, p_info zeroed, b"UPX!" count, plus the string tokens of UPX's
own stub texts. PASS needs all of:

  1. per chip, the multiset of clean recipes is contained in the multiset of
     malware recipes (recipe = scripts/upx_recipe.RECIPE)
  2. no field value and no stub token is found on packed clean files but not
     on packed malware, per chip and over all chips
  3. no packed clean file carries the tokens "5.31" or "1996-2026" or the
     bytes "$Id: UPX 5.31"
  4. a depth-3 decision tree on the fields, trained with one chip held out at
     a time (the evaluation's leave-one-architecture-out), separates clean
     from malware on the held-out chips with AUROC <= 0.60

Writes reports/upx_parity.md with the evidence and the remaining differences:
truncated malware, loader sizes, b"UPX!" counts, the UPX loader's other texts
(which come with the release that packed a file, so they are reported, with
the AUROC a tree reaches when it may also use them, but not edited or part of
PASS) and tokens next to stub texts. Nothing is executed or changed except the
report. Exit 0 on PASS, 1 otherwise.
"""
from __future__ import annotations

import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import numpy as np  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402
from sklearn.preprocessing import OrdinalEncoder  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402

import upx_recipe as ur  # noqa: E402
from phylax import dataset  # noqa: E402
from phylax.features.strings_consts import _STR, _TOKEN, ARCH_WORDS  # noqa: E402

REPORT = ROOT / "reports" / "upx_parity.md"
SIDECAR = ROOT / "samples" / "benign" / "upx" / "recipes.json"
AUROC_MAX = 0.60
SEED = 1337
FORBIDDEN = ("5.31", "1996-2026")
NEAR_STUB = re.compile(rb"(?i)upx|\$info|\$id|prot_exec|/proc/self|memfd")


def near_stub_tokens(raw: bytes) -> set[str]:
    """Tokens of whole printable runs that contain a stub text, with whatever
    printable bytes stand next to it (as the string features would cut them)."""
    out = set()
    for m in _STR.finditer(raw):
        s = m.group()
        if NEAR_STUB.search(s) and not ARCH_WORDS.search(s.decode("ascii")):
            out.update(_TOKEN.findall(s.decode("ascii").lower()))
    return out


def fmt(v) -> str:
    return str(v)


def main() -> int:
    rows = [r for r in dataset.read_manifest(ROOT / "data" / "manifest.csv") if r.packed in ("upx", "upx-tampered")]
    items = []
    for r in rows:
        raw = (ROOT / r.path).read_bytes()
        f = ur.fields(raw)
        f.update(row=r, label="clean" if r.label == "benign" else "malware", stub=ur.stub_tokens(raw),
                 near=near_stub_tokens(raw), tokens=ur.all_tokens(raw), id531=b"$Id: UPX 5.31" in raw)
        items.append(f)
    clean = [f for f in items if f["label"] == "clean"]
    mal = [f for f in items if f["label"] == "malware"]
    if not clean or not mal:
        print(f"need packed clean and packed malware rows in the manifest (clean {len(clean)}, malware {len(mal)}); "
              "run scripts/pack_benign.py and `phylax manifest add samples\\benign\\upx --label benign --source upx-mirror`")
        return 1
    chips = sorted({f["row"].chip for f in items})
    checks: list[tuple[str, bool, str]] = []

    # 1. per-chip recipe multisets
    bad = []
    for ch in chips:
        c = Counter(ur.recipe(f) for f in clean if f["row"].chip == ch)
        m = Counter(ur.recipe(f) for f in mal if f["row"].chip == ch)
        extra = c - m
        if extra:
            bad.append(f"{ch}: {sum(extra.values())} clean recipes beyond the malware's")
    equal = all(Counter(ur.recipe(f) for f in clean if f["row"].chip == ch)
                == Counter(ur.recipe(f) for f in mal if f["row"].chip == ch) for ch in chips)
    checks.append(("per chip, clean recipe multiset is contained in the malware recipe multiset", not bad,
                   "; ".join(bad) or ("equal on every chip" if equal else "contained on every chip")))
    with_count = [ch for ch in chips if Counter(ur.recipe(f, ur.FIELDS) for f in clean if f["row"].chip == ch)
                  - Counter(ur.recipe(f, ur.FIELDS) for f in mal if f["row"].chip == ch)]

    # 2. no clean-only value or stub token
    only = []
    for k in ur.FIELDS:
        for scope in [None] + chips:
            cv = {f[k] for f in clean if scope in (None, f["row"].chip)}
            mv = {f[k] for f in mal if scope in (None, f["row"].chip)}
            for v in sorted(cv - mv, key=str):
                only.append(f"{k}={v} ({scope or 'all chips'})")
    checks.append(("no field value is on packed clean files only", not only, "; ".join(only) or "none"))
    tok_only = []
    for scope in [None] + chips:
        ct = set().union(*[f["stub"] for f in clean if scope in (None, f["row"].chip)])
        mt = set().union(*[f["stub"] for f in mal if scope in (None, f["row"].chip)])
        tok_only += [f"{t} ({scope or 'all chips'})" for t in sorted(ct - mt)]
    checks.append(("no UPX stub token is on packed clean files only", not tok_only, "; ".join(tok_only) or "none"))

    # 3. the UPX 5.31 tokens
    hits = [f"{Path(f['row'].path).name} ({', '.join(t for t in FORBIDDEN if t in f['tokens'])}"
            f"{', $Id: UPX 5.31' if f['id531'] else ''})" for f in clean
            if f["id531"] or any(t in f["tokens"] for t in FORBIDDEN)]
    checks.append(('no packed clean file carries "5.31", "1996-2026" or "$Id: UPX 5.31"', not hits,
                   "; ".join(hits) or f"absent from all {len(clean)}"))

    # 4. depth-3 tree, one chip held out at a time
    X = OrdinalEncoder().fit_transform(np.array([[fmt(f[k]) for k in ur.FIELDS] for f in items], dtype=object))
    y = np.array([f["label"] == "malware" for f in items], dtype=int)
    g = np.array([f["row"].chip for f in items])
    oof = np.zeros(len(items))
    per_chip = {}
    for ch in chips:
        te = g == ch
        tree = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X[~te], y[~te])
        oof[te] = tree.predict_proba(X[te])[:, list(tree.classes_).index(1)] if 1 in tree.classes_ else 0.0
        per_chip[ch] = roc_auc_score(y[te], oof[te]) if len(set(y[te])) == 2 else float("nan")
    auc = roc_auc_score(y, oof)
    full = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X, y)
    auc_in = roc_auc_score(y, full.predict_proba(X)[:, 1])
    checks.append((f"depth-3 tree, chip held out: AUROC <= {AUROC_MAX:.2f}", auc <= AUROC_MAX,
                   f"AUROC {auc:.3f} on held-out chips (trained on all rows and scored on them: {auc_in:.3f})"))
    passed = all(ok for _, ok, _ in checks)
    # not part of PASS: the same tree when it may also use which loader texts a file carries
    Xt = OrdinalEncoder().fit_transform(np.array([[fmt(f[k]) for k in (*ur.FIELDS, *ur.TEXTS)] for f in items],
                                                 dtype=object))
    oof_t = np.zeros(len(items))
    for ch in chips:
        te = g == ch
        tree = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(Xt[~te], y[~te])
        oof_t[te] = tree.predict_proba(Xt[te])[:, list(tree.classes_).index(1)] if 1 in tree.classes_ else 0.0
    auc_t = roc_auc_score(y, oof_t)

    # residual differences
    resid = []
    pairs = []
    if SIDECAR.exists():
        by_sha = {f["row"].sha256: f for f in items}
        for x in json.loads(SIDECAR.read_text(encoding="utf-8")):
            a, b = by_sha.get(x["sha256"]), by_sha.get(x["mirrors"]["sha256"])
            if a and b:
                pairs.append((a, b))
    trunc = [b for _, b in pairs if b["truncated"]]
    if trunc:
        fam = Counter(f"{b['row'].family} {b['row'].chip}" for b in trunc)
        resid.append(f"{len(trunc)} packed malware files are cut short (file shorter than its LOAD segments; "
                     f"{', '.join(f'{k} {v}' for k, v in sorted(fam.items()))}). Their twins are complete: they show "
                     "the same headers (no PackHeader, no `$Id`, no banner, one `UPX!`) with those parts zeroed, "
                     "but keep the rest of the UPX loader and its texts.")
    pad = [b for _, b in pairs if b["zero_tail"]]
    if pad:
        resid.append(f"{len(pad)} malware file ends in {', '.join(str(b['zero_tail']) for b in pad)} zero bytes after its "
                     "PackHeader; its twin has the same number of zero bytes appended.")
    cnt = [(a, b) for a, b in pairs if a["upx_count"] != b["upx_count"]]
    for a, b in cnt:
        resid.append(f"`UPX!` count differs for {b['row'].chip} {b['row'].sha256[:12]} ({b['id_version']}): malware "
                     f"{b['upx_count']}, twin {a['upx_count']}. The extra copy sits inside the packed data and depends on "
                     "the packed program's layout; UPX 3.91 packs only one of the clean x86_64 programs.")
    if with_count:
        resid.append(f"With the `UPX!` count added to the recipe, the clean multiset is not contained on: "
                     f"{', '.join(with_count)}.")
    ls = [abs(a["lsize"] - b["lsize"]) for a, b in pairs]
    if ls:
        exact = sum(1 for a, b in pairs if (a["lsize"], a["l_checksum"]) == (b["lsize"], b["l_checksum"]))
        resid.append(f"Loader size stored in l_info: twin and malware differ by median {statistics.median(ls):.0f} bytes, "
                     f"max {max(ls)}; {exact} of {len(pairs)} pairs have the identical loader (size and checksum). "
                     "The largest gaps are the malware built with modified UPX releases (no `$Id`, smaller loader).")
    li = sum(1 for a, b in pairs if a["l_info"] != b["l_info"])
    if pairs:
        resid.append(f"l_info offset (it follows the number of program headers UPX writes, which depends on the packed "
                     f"program): differs in {li} of {len(pairs)} pairs.")
    texts = []
    for name, rx in ur.TEXTS.items():
        extra = [(a, b) for a, b in pairs if a[name] and not b[name]]
        if extra:
            why = Counter("malware cut short" if b["truncated"] else
                          "malware from a modified UPX build" if b["id_version"] == "none" else "other" for _, b in extra)
            texts.append(f"`{rx.pattern.decode().replace(chr(92), '')}`: on {sum(f[name] for f in clean)} clean and "
                         f"{sum(f[name] for f in mal)} malware files; {len(extra)} twins carry it where their malware does "
                         f"not ({', '.join(f'{k} {v}' for k, v in sorted(why.items()))})")
    if texts:
        resid.append("The UPX loader's own texts come with the release that packed the twin, so a twin carries them "
                     "where its malware lost them (cut short) or never had them (modified UPX build): "
                     + "; ".join(texts) + ". Their tokens are also on packed malware (no clean-only token), but more "
                     f"often on clean files. A depth-3 tree that may also use their presence reaches AUROC {auc_t:.3f} "
                     "with one chip held out (not part of the PASS criterion, which uses the fields above).")
    near_c = set().union(*[f["near"] for f in clean])
    near_m = set().union(*[f["near"] for f in mal])
    if near_c - near_m:
        resid.append("Tokens of printable runs next to stub texts, on clean files only (the bytes next to a text "
                     "differ between UPX builds and programs): " + ", ".join(f"`{t}`" for t in sorted(near_c - near_m)))
    sizes = {lab: [f["size"] for f in grp] for lab, grp in (("clean", clean), ("malware", mal))}

    lines = ["# UPX separability check: packed clean vs packed malware", "",
             f"Written by `scripts/upx_parity_check.py` (read-only). {len(clean)} packed clean rows and {len(mal)} packed "
             "malware rows of `data/manifest.csv`; fields from `scripts/upx_recipe.py`.", "",
             f"**Result: {'PASS' if passed else 'FAIL'}**", "",
             "| check | result | detail |", "|---|---|---|"]
    lines += [f"| {name} | {'pass' if ok else 'FAIL'} | {detail} |" for name, ok, detail in checks]
    lines += ["", "## Rows per chip", "", "| chip | packed clean | packed malware | held-out AUROC |", "|---|---|---|---|"]
    for ch in chips:
        lines.append(f"| {ch} | {sum(f['row'].chip == ch for f in clean)} | {sum(f['row'].chip == ch for f in mal)} | "
                     f"{per_chip[ch]:.3f} |")
    lines += ["", "## Field values (clean / malware)", ""]
    for k in (*ur.FIELDS, *ur.TEXTS):
        cc, mc = Counter(fmt(f[k]) for f in clean), Counter(fmt(f[k]) for f in mal)
        vals = sorted(set(cc) | set(mc))
        lines.append(f"- `{k}`{' (loader text, reported only)' if k in ur.TEXTS else ''}: "
                     + ", ".join(f"{v} {cc[v]}/{mc[v]}" for v in vals))
    ct = Counter(t for f in clean for t in f["stub"])
    mt = Counter(t for f in mal for t in f["stub"])
    lines += ["", "## UPX stub tokens (files with the token, clean / malware)", "",
              ", ".join(f"`{t}` {ct[t]}/{mt[t]}" for t in sorted(set(ct) | set(mt))), "",
              "## Remaining differences", ""]
    lines += [f"- {r}" for r in resid] or ["- none"]
    lines += ["", f"Packed file size, median: clean {statistics.median(sizes['clean']):,.0f} bytes, malware "
              f"{statistics.median(sizes['malware']):,.0f} bytes (the twins are chosen by the malware's unpacked size)."]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
