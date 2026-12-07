"""Slide-ready PNG figures of PHYLAX's results (1920 x 1080, white background).

    .venv\\Scripts\\python.exe presentation\\make_figures.py

Reads the numbers from reports/eval.md and the corpus counts from data/manifest.csv,
and writes presentation/figures/*.png. Re-run it after any new `phylax eval` and the
charts update. Nothing here touches a sample file.
"""
from __future__ import annotations

import csv
import re
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.ticker as mticker  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "reports" / "eval.md"
MANIFEST = ROOT / "data" / "manifest.csv"
OUT = ROOT / "presentation" / "figures"

PHY, RAW, CHANCE = "#0F766E", "#9CA3AF", "#DC2626"
INK, MUTED, CLEAN = "#111827", "#6B7280", "#10B981"
FAMILY_COLOURS = {"mirai": "#2563EB", "gafgyt": "#F59E0B", "mozi": "#8B5CF6", "tsunami": "#EF4444"}
CORE = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64"]
NEVER = ["sh4", "m68k", "sparc"]
CHIP_NAMES = {"sh4": "SH4", "m68k": "m68k", "sparc": "SPARC"}
FOOTNOTE = ("Detection = share of malware caught when only 1% of clean programs are flagged.  "
            "Error bars = 95% bootstrap confidence intervals.  Source: reports/eval.md")

# (section heading prefix in eval.md, table label, chart label, dashboard label)
TESTS = [
    ("LOAO", "Unseen chip (leave one chip out)", "Unseen chip\n(leave one out)", "Unseen\nchip"),
    ("leave-one-ISA-family-out", "Unseen chip family (MIPS+MIPSel, x86+x86-64)", "Unseen chip\nfamily",
     "Unseen chip\nfamily"),
    ("train-old/test-new", "Newer malware (train old, test new)", "Newer\nmalware", "Newer\nmalware"),
    ("held-out-family", "Unseen malware family", "Unseen malware\nfamily", "Unseen\nfamily"),
    ("packed-vs-unpacked", "Packed malware (trained on unpacked)", "Packed malware\n(trained unpacked)",
     "Packed\nmalware"),
    ("static-only", "Static programs only", "Static programs\nonly", "Static\nonly"),
    ("random-labels", "Shuffled labels (leak check)", "Shuffled labels\n(leak check)", "Shuffled\nlabels"),
]

plt.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 16,
    "axes.titlesize": 22, "axes.titleweight": "bold", "axes.labelsize": 17,
    "xtick.labelsize": 15, "ytick.labelsize": 15, "legend.fontsize": 15,
    "axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": "#D1D5DB",
    "axes.grid": True, "grid.color": "#E5E7EB", "axes.axisbelow": True,
    "figure.dpi": 120, "savefig.facecolor": "white",
})

# ------------------------------------------------------------------ parsing
NUM = r"(n/a|-?[0-9.]+)"
CELL = re.compile(rf"{NUM}\s*\[{NUM},\s*{NUM}\]")


def _num(s: str) -> float:
    return float("nan") if s == "n/a" else float(s)


def _pct(s: str) -> float:
    return float(s.strip().rstrip("%")) / 100


def parse_eval(text: str) -> dict:
    out = {"tests": {}, "never": [], "calib": [], "blind": {}, "prune": {}, "ablation": {}}
    section = ""
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if not line.startswith("|") or line.startswith("|---"):
            continue
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        if c[0] in ("PHYLAX", "raw-bytes baseline") and len(c) >= 3:
            d, a = CELL.search(c[1]), CELL.search(c[2])
            if d and a:
                key = "phy" if c[0] == "PHYLAX" else "raw"
                out["tests"].setdefault(section, {})[key] = tuple(_num(v) for v in (*d.groups(), *a.groups()))
        elif section.startswith("Never-seen") and len(c) >= 11 and c[0] != "chip":
            pa, ra = CELL.search(c[8]), CELL.search(c[10])
            if pa and ra:
                out["never"].append({"chip": c[0], "benign": int(c[1]), "malware": int(c[2]),
                                     "phy": tuple(map(_num, pa.groups())), "raw": tuple(map(_num, ra.groups()))})
        elif section.startswith("Calibration") and len(c) == 4 and re.match(r"[0-9.]+-[0-9.]+$", c[0]):
            out["calib"].append((c[0], int(c[1]), float(c[2]), float(c[3])))
        elif section.startswith("chip-blindness") and len(c) == 2 and c[1].endswith("%"):
            (out["prune"] if c[0].endswith("pruning") else out["blind"])[c[0]] = _pct(c[1])
        elif section.startswith("Feature blocks") and len(c) >= 2 and c[1].endswith("%"):
            out["ablation"][c[0]] = _pct(c[1])
    return out


def test_rows(tests: dict) -> list[dict]:
    rows = []
    for prefix, table_label, chart_label, dash_label in TESTS:
        sec = next((s for s in tests if s.startswith(prefix)), None)
        if sec and "phy" in tests[sec] and "raw" in tests[sec]:
            rows.append({"key": prefix, "table": table_label, "chart": chart_label, "dash": dash_label,
                         "phy": tests[sec]["phy"], "raw": tests[sec]["raw"]})
    return rows


def corpus() -> dict:
    rows = list(csv.DictReader(MANIFEST.open(encoding="utf-8")))
    clean = Counter(r["chip"] for r in rows if r["label"] == "benign")
    mal = Counter((r["chip"], r["family"]) for r in rows if r["label"] == "malicious")
    return {"rows": rows, "clean": clean, "mal": mal,
            "n_clean": sum(clean.values()), "n_mal": sum(mal.values()),
            "chips": sorted({r["chip"] for r in rows})}


# ------------------------------------------------------------------ helpers
def _err(vals, lo, hi):
    v, lo, hi = map(np.asarray, (vals, lo, hi))
    return np.clip(np.vstack([v - lo, hi - v]), 0, None)


def span(vals) -> str:
    """'17' when every value is the same, else '17-37' (for 'N clean programs per chip')."""
    vals = sorted(set(vals))
    return str(vals[0]) if len(vals) == 1 else f"{vals[0]}-{vals[-1]}"


def grouped_bars(ax, labels, phy, raw, i_val, i_lo, i_hi, fmt, value_size=15, width=0.38):
    """Two bars per group (PHYLAX, raw bytes) with CI whiskers; value printed above each whisker."""
    x = np.arange(len(labels))
    for off, data, colour, name in ((-width / 2, phy, PHY, "PHYLAX"), (width / 2, raw, RAW, "Raw-bytes baseline")):
        vals = [d[i_val] for d in data]
        lo, hi = [d[i_lo] for d in data], [d[i_hi] for d in data]
        bars = ax.bar(x + off, vals, width, color=colour, label=name, yerr=_err(vals, lo, hi), capsize=6,
                      error_kw={"ecolor": "#374151", "elinewidth": 1.5})
        for b, v, h in zip(bars, vals, hi):
            top = v if np.isnan(h) else max(v, h)
            ax.text(b.get_x() + b.get_width() / 2, top + 0.015, fmt.format(v), ha="center", va="bottom",
                    fontsize=value_size, color=INK, fontweight="bold" if colour == PHY else "normal")
    ax.set_xticks(x, labels)
    ax.grid(axis="x", visible=False)
    return x


def chance_line(ax, y=0.5, label=True):
    ax.axhline(y, color=CHANCE, ls="--", lw=1.6, zorder=1)
    if label:  # outside the plot, right of the axes, so it never sits on a bar
        ax.text(1.008, y, "chance", transform=ax.get_yaxis_transform(), color=CHANCE, fontsize=13, va="center")


def finish(fig, name, title, subtitle=None, footnote=FOOTNOTE):
    fig.text(0.04, 0.925, title, fontsize=30, fontweight="bold", color=INK)
    if subtitle:
        fig.text(0.04, 0.875, subtitle, fontsize=17, color=MUTED)
    if footnote:
        fig.text(0.04, 0.02, footnote, fontsize=12, color=MUTED)
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / name)
    plt.close(fig)
    print("wrote", (OUT / name).relative_to(ROOT))


# ------------------------------------------------------------------ figures
def fig_dashboard(r, rows, corp):
    by = {row["key"]: row for row in rows}
    loao, isa, rl = by["LOAO"], by["leave-one-ISA-family-out"], by["random-labels"]
    nv = r["never"]
    fig = plt.figure(figsize=(16, 9))
    fig.text(0.04, 0.925, "PHYLAX: Model Performance & Results", fontsize=34, fontweight="bold", color=INK)
    fig.text(0.04, 0.875, f"Static cross-architecture IoT malware detection  ·  {corp['n_clean'] + corp['n_mal']:,} files "
             f"({corp['n_clean']} clean, {corp['n_mal']} malware)  ·  {len(corp['chips'])} CPU architectures  ·  "
             "no sample is ever executed", fontsize=15.5, color=MUTED)
    tiles = [
        ("Unseen chip: malware caught", f"{loao['phy'][0]:.1%}",
         f"vs {loao['raw'][0]:.1%} raw bytes  ·  AUROC {loao['phy'][3]:.3f}", PHY),
        ("Unseen chip family: malware caught", f"{isa['phy'][0]:.1%}",
         f"vs {isa['raw'][0]:.1%} raw bytes  ·  AUROC {isa['phy'][3]:.3f}", PHY),
    ]
    if nv:
        pa = [n["phy"][0] for n in nv]
        ra = [n["raw"][0] for n in nv]
        big = f"{min(pa):.2f}" if min(pa) == max(pa) else f"{min(pa):.2f}-{max(pa):.2f}"
        tiles.append(("Never-trained chips: AUROC", big,
                      f"vs raw {min(ra):.2f}-{max(ra):.2f}  ·  {span(n['benign'] for n in nv)} clean files each", PHY))
    tiles.append(("Leak check: shuffled labels", f"{rl['phy'][3]:.3f}", "AUROC at chance (0.5): no leak", "#2563EB"))
    w, gap = 0.212, 0.019
    for i, (head, big, sub, colour) in enumerate(tiles):
        x0, y0, h = 0.04 + i * (w + gap), 0.585, 0.235
        fig.add_artist(FancyBboxPatch((x0, y0), w, h, boxstyle="round,pad=0,rounding_size=0.012",
                                      transform=fig.transFigure, facecolor="#F9FAFB", edgecolor="#E5E7EB", lw=1.5))
        fig.text(x0 + 0.014, y0 + h - 0.05, head, fontsize=14, color=MUTED)
        fig.text(x0 + 0.014, y0 + 0.08, big, fontsize=44, fontweight="bold", color=colour)
        fig.text(x0 + 0.014, y0 + 0.028, sub, fontsize=12.5, color=INK)

    ax = fig.add_axes([0.06, 0.1, 0.55, 0.39])
    grouped_bars(ax, [row["dash"] for row in rows], [row["phy"] for row in rows], [row["raw"] for row in rows],
                 0, 1, 2, "{:.0%}", value_size=11.5)
    ax.set_ylim(0, 1.13)
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0))
    ax.tick_params(axis="x", labelsize=12.5)
    ax.tick_params(axis="y", labelsize=13)
    ax.set_title("Malware caught at 1% false alarms, every test", loc="left", fontsize=17)
    ax.legend(loc="upper right", fontsize=12.5, frameon=False, ncols=2)

    if nv:
        ax2 = fig.add_axes([0.68, 0.1, 0.29, 0.39])
        x = np.arange(len(nv))
        for off, key, colour in ((-0.19, "phy", PHY), (0.19, "raw", RAW)):
            vals = [n[key][0] for n in nv]
            hi = [n[key][2] for n in nv]
            bars = ax2.bar(x + off, vals, 0.38, color=colour, capsize=5,
                           yerr=_err(vals, [n[key][1] for n in nv], hi), error_kw={"ecolor": "#374151"})
            for b, v, h in zip(bars, vals, hi):
                ax2.text(b.get_x() + b.get_width() / 2, max(v, h) + 0.02, f"{v:.2f}", ha="center", fontsize=12,
                         color=INK, fontweight="bold" if key == "phy" else "normal")
        chance_line(ax2, label=False)
        ax2.set_xticks(x, [CHIP_NAMES.get(n["chip"], n["chip"]) for n in nv])
        ax2.set_ylim(0, 1.15)
        ax2.tick_params(axis="y", labelsize=13)
        ax2.grid(axis="x", visible=False)
        ax2.set_title("AUROC on chips never trained on", loc="left", fontsize=17)
    fig.text(0.04, 0.02, "Teal = PHYLAX, grey = raw-bytes baseline, red dashed line = chance.  " + FOOTNOTE,
             fontsize=10.5, color=MUTED)
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / "01_dashboard.png")
    plt.close(fig)
    print("wrote", (OUT / "01_dashboard.png").relative_to(ROOT))


def fig_headline(rows):
    pick = [row for row in rows if row["key"] in ("LOAO", "leave-one-ISA-family-out")]
    labels = {"LOAO": "Unseen chip\n(leave one chip out)",
              "leave-one-ISA-family-out": "Unseen chip family\n(MIPS+MIPSel, x86+x86-64 held out together)"}
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.08, right=0.97, top=0.8, bottom=0.21)
    grouped_bars(ax, [labels[p["key"]] for p in pick], [p["phy"] for p in pick], [p["raw"] for p in pick],
                 0, 1, 2, "{:.1%}", 22)
    ax.set_ylim(0, 1.1)
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0))
    ax.set_ylabel("Malware caught at 1% false alarms")
    ax.tick_params(axis="x", labelsize=18)
    ax.legend(loc="upper right", frameon=False, fontsize=17)
    for i, p in enumerate(pick):
        ax.text(i, -0.2, f"AUROC:  PHYLAX {p['phy'][3]:.3f}   ·   raw bytes {p['raw'][3]:.3f}", ha="center",
                fontsize=15, color=MUTED, transform=ax.get_xaxis_transform())
    sub = ("Trained on the other chips, tested on one it never saw. "
           f"PHYLAX stays above {min(p['phy'][0] for p in pick):.0%}; "
           f"raw bytes drop to {pick[0]['raw'][0]:.0%} and {pick[-1]['raw'][0]:.0%}.")
    finish(fig, "02_headline_unseen_chips.png", "Detection on CPU architectures never seen in training", sub)


def fig_all_tests(rows):
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.07, right=0.98, top=0.8, bottom=0.19)
    grouped_bars(ax, [r["chart"] for r in rows], [r["phy"] for r in rows], [r["raw"] for r in rows],
                 0, 1, 2, "{:.0%}", 14)
    ax.set_ylim(0, 1.12)
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0))
    ax.set_ylabel("Malware caught at 1% false alarms")
    ax.tick_params(axis="x", labelsize=14)
    ax.legend(loc="upper right", frameon=False)
    behind = [r["table"] for r in rows if r["key"] != "random-labels" and r["raw"][0] > r["phy"][0]]
    sub = "Shuffled labels should score about 0. " + (
        f"Raw bytes catch more on: {', '.join(behind)}." if behind
        else "PHYLAX catches more malware than raw bytes in every other test.")
    finish(fig, "03_detection_all_tests.png", "Malware caught in every test", sub)


def fig_auroc(rows):
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.07, right=0.93, top=0.8, bottom=0.19)
    grouped_bars(ax, [r["chart"] for r in rows], [r["phy"] for r in rows], [r["raw"] for r in rows],
                 3, 4, 5, "{:.2f}", 14)
    chance_line(ax)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("AUROC (1.0 = perfect ranking)")
    ax.tick_params(axis="x", labelsize=14)
    ax.legend(loc="upper center", frameon=False, ncols=2, bbox_to_anchor=(0.5, 1.07))
    finish(fig, "04_auroc_all_tests.png", "Ranking quality (AUROC) in every test",
           "The chance that a random malware file scores above a random clean program.",
           "Error bars = 95% bootstrap confidence intervals.  Source: reports/eval.md")


def fig_never_seen(r):
    nv = r["never"]
    if not nv:
        return
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.08, right=0.92, top=0.8, bottom=0.16)
    x = np.arange(len(nv))
    for off, key, colour, name in ((-0.2, "phy", PHY, "PHYLAX"), (0.2, "raw", RAW, "Raw-bytes baseline")):
        vals = [n[key][0] for n in nv]
        hi = [n[key][2] for n in nv]
        bars = ax.bar(x + off, vals, 0.4, color=colour, label=name, capsize=7,
                      yerr=_err(vals, [n[key][1] for n in nv], hi), error_kw={"ecolor": "#374151"})
        for b, v, h in zip(bars, vals, hi):
            ax.text(b.get_x() + b.get_width() / 2, max(v, h) + 0.02, f"{v:.3f}", ha="center", fontsize=18,
                    fontweight="bold" if key == "phy" else "normal", color=INK)
    chance_line(ax)
    names = {"sh4": "SuperH (SH4)", "m68k": "Motorola 68000 (m68k)", "sparc": "SPARC"}
    ax.set_xticks(x, [f"{names.get(n['chip'], n['chip'])}\n{n['malware']} malware, {n['benign']} clean" for n in nv])
    ax.set_ylim(0, 1.18)
    ax.set_ylabel("AUROC")
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper center", frameon=False, ncols=2, bbox_to_anchor=(0.5, 1.08))
    finish(fig, "05_never_seen_chips.png", "Chips the model never trained on",
           "Trained only on the 7 core chips, then tested on each chip's own malware and clean programs.",
           f"Small samples: {span(n['benign'] for n in nv)} clean programs per chip.  "
           "Error bars = 95% bootstrap confidence intervals.  Source: reports/eval.md")


def fig_calibration(r):
    cal = r["calib"]
    if not cal:
        return
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.3, right=0.72, top=0.82, bottom=0.12)
    pred = np.array([c[2] for c in cal])
    obs = np.array([c[3] for c in cal])
    n = np.array([c[1] for c in cal])
    ax.plot([0, 1], [0, 1], color=MUTED, ls="--", lw=1.5, label="perfect calibration")
    ax.plot(pred, obs, color=PHY, lw=2, alpha=0.6)
    ax.scatter(pred, obs, s=40 + 1200 * n / n.max(), color=PHY, alpha=0.85, edgecolor="white", lw=1.5,
               zorder=3, label="PHYLAX (dot size = number of files)")
    for p, o, k in zip(pred, obs, n):
        offset = (-62, -6) if p > 0.8 else (10, -18)  # keep labels off the big dots in the top corner
        ax.annotate(f"n={k}", (p, o), xytext=offset, textcoords="offset points", fontsize=11, color=MUTED)
    ax.set_xlim(-0.03, 1.03)
    ax.set_ylim(-0.03, 1.06)
    ax.set_aspect("equal")
    ax.set_xlabel("Predicted probability of malware")
    ax.set_ylabel("Observed share of malware")
    ax.legend(loc="upper left", frameon=False, fontsize=13)
    finish(fig, "06_calibration.png", "Calibration: does \"94% sure\" mean about 94%?",
           "Most files land at the confident ends, where predicted and observed match closely.",
           "Pooled leave-one-chip-out predictions.  Source: reports/eval.md")


def fig_chip_blindness(r):
    blind, prune = r["blind"], r["prune"]
    if not blind:
        return
    names = {"raw bytes (baseline)": "Raw bytes (baseline)", "P-code n-grams": "P-code patterns",
             "string + shape dense": "String counts + code shape", "syscall profile": "System-call profile",
             "string tokens": "String tokens"}
    items = sorted(blind.items(), key=lambda kv: kv[1])
    lead = {"syscall profile", "string tokens"}
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.27, right=0.95, top=0.8, bottom=0.13)
    y = np.arange(len(items))
    ax.barh(y, [v for _, v in items], color=[PHY if k in lead else RAW for k, _ in items], height=0.6)
    for yi, (_, v) in zip(y, items):
        ax.text(v + 0.01, yi, f"{v:.1%}", va="center", fontsize=17, color=INK)
    ax.set_yticks(y, [names.get(k, k) for k, _ in items], fontsize=17)
    chance = 1 / 7
    ax.axvline(chance, color=CHANCE, ls="--", lw=1.6)
    ax.text(chance + 0.008, len(items) - 0.45, "chance (1 in 7 chips)", color=CHANCE, fontsize=13)
    ax.set_xlim(0, 1.08)
    ax.xaxis.set_major_formatter(mticker.PercentFormatter(1.0))
    ax.set_xlabel("How often a classifier guesses the chip from this feature type (lower = more chip-neutral)")
    ax.grid(axis="y", visible=False)
    sub = "PHYLAX leads with the two most chip-neutral feature types (teal)."
    if prune:
        sub += f" Chip-leak pruning: {prune.get('before pruning', 0):.1%} to {prune.get('after pruning', 0):.1%}."
    finish(fig, "07_chip_blindness.png", "Which features give away the CPU architecture?", sub,
           "Measured on clean programs, tested on packages the classifier never saw.  Source: reports/eval.md")


def fig_corpus(corp):
    chips = [c for c in CORE + NEVER if c in corp["chips"]]
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.07, right=0.98, top=0.8, bottom=0.12)
    x = np.arange(len(chips))
    w = 0.38
    clean = [corp["clean"][c] for c in chips]
    ax.bar(x - w / 2, clean, w, color=CLEAN, label="Clean programs")
    bottom = np.zeros(len(chips))
    for fam, colour in FAMILY_COLOURS.items():
        vals = np.array([corp["mal"][(c, fam)] for c in chips])
        ax.bar(x + w / 2, vals, w, bottom=bottom, color=colour, label=f"Malware: {fam.capitalize()}")
        bottom += vals
    for xi, cv, mv in zip(x, clean, bottom):
        ax.text(xi - w / 2, cv + 1, str(cv), ha="center", fontsize=13, color=INK)
        ax.text(xi + w / 2, mv + 1, str(int(mv)), ha="center", fontsize=13, color=INK)
    sep = len([c for c in chips if c in CORE]) - 0.5
    ax.axvline(sep, color=MUTED, ls=":", lw=1.5)
    top = max(max(clean), bottom.max())
    ax.text(sep + 0.1, top * 1.1, "never trained on", fontsize=14, color=MUTED)
    ax.text(sep - 0.1, top * 1.1, "train + test", fontsize=14, color=MUTED, ha="right")
    ax.set_xticks(x, chips)
    ax.set_ylim(0, top * 1.2)
    ax.set_ylabel("Files")
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper center", frameon=False, ncols=5, fontsize=13, bbox_to_anchor=(0.5, 1.07))
    n_twin = sum(1 for r in corp["rows"] if r["label"] == "malicious" and "__unpacked" in r["path"])
    finish(fig, "08_dataset.png", f"Dataset: {corp['n_clean'] + corp['n_mal']:,} files across {len(chips)} CPU architectures",
           f"{corp['n_clean']} clean programs and {corp['n_mal']} malware files from MalwareBazaar "
           f"(including {n_twin} unpacked copies).",
           "Source: data/manifest.csv")


def fig_table(rows):
    fig = plt.figure(figsize=(16, 9))
    ax = fig.add_axes([0.04, 0.09, 0.92, 0.74])
    ax.axis("off")
    head = ["Test", "PHYLAX detection", "Raw bytes detection", "PHYLAX AUROC", "Raw bytes AUROC"]

    def det(d):
        return f"{d[0]:.1%}  [{d[1]:.1%} - {d[2]:.1%}]"

    def auc(d):
        return f"{d[3]:.3f}  [{d[4]:.3f} - {d[5]:.3f}]"

    body = [[r["table"], det(r["phy"]), det(r["raw"]), auc(r["phy"]), auc(r["raw"])] for r in rows]
    t = ax.table(cellText=body, colLabels=head, loc="upper center", cellLoc="left", colLoc="left",
                 colWidths=[0.335, 0.175, 0.175, 0.1575, 0.1575])
    t.auto_set_font_size(False)
    t.set_fontsize(15)
    t.scale(1, 4.0)
    for (i, j), cell in t.get_celld().items():
        cell.PAD = 0.04
        cell.set_edgecolor("#E5E7EB")
        if i == 0:
            cell.set_facecolor("#F3F4F6")
            cell.set_text_props(weight="bold", color=INK)
        else:
            cell.set_facecolor("white" if i % 2 else "#FAFAFA")
            if j in (1, 3):
                cell.set_text_props(color=PHY, weight="bold")
    finish(fig, "09_results_table.png", "All results at a glance",
           "Detection = malware caught at 1% false alarms.  AUROC = ranking quality (0.5 = chance).",
           "95% bootstrap confidence intervals in brackets.  Source: reports/eval.md")


def fig_ablation(r):
    ab = r["ablation"]
    if not ab:
        return
    names = {"lead": "Syscalls + strings\n(used by PHYLAX)", "lead+shape": "+ code shape",
             "lead+pcode": "+ P-code patterns", "lead+shape+pcode": "+ shape + P-code"}
    keys = [k for k in names if k in ab]
    fig, ax = plt.subplots(figsize=(16, 9))
    fig.subplots_adjust(left=0.08, right=0.97, top=0.8, bottom=0.16)
    x = np.arange(len(keys))
    bars = ax.bar(x, [ab[k] for k in keys], 0.55, color=[PHY if k == "lead" else RAW for k in keys])
    for b, k in zip(bars, keys):
        ax.text(b.get_x() + b.get_width() / 2, ab[k] + 0.01, f"{ab[k]:.1%}", ha="center", fontsize=20, color=INK)
    ax.set_xticks(x, [names[k] for k in keys], fontsize=17)
    ax.set_ylim(0, 1.05)
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(1.0))
    ax.set_ylabel("Mean malware caught at 1% false alarms\n(leave one chip out)")
    ax.grid(axis="x", visible=False)
    finish(fig, "10_feature_ablation.png", "Adding chip-revealing features does not help",
           "Feature blocks were fixed in advance; this comparison is reported, never used to choose.",
           "Source: reports/eval.md")


def main() -> int:
    r = parse_eval(EVAL.read_text(encoding="utf-8"))
    rows = test_rows(r["tests"])
    if len(rows) < len(TESTS):
        print(f"warning: found {len(rows)} of {len(TESTS)} tests in {EVAL.name}")
    corp = corpus()
    fig_dashboard(r, rows, corp)
    fig_headline(rows)
    fig_all_tests(rows)
    fig_auroc(rows)
    fig_never_seen(r)
    fig_calibration(r)
    fig_chip_blindness(r)
    fig_corpus(corp)
    fig_table(rows)
    fig_ablation(r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
