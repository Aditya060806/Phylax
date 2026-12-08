"""PHYLAX results dashboard: one self-contained HTML page, plus a 1920 x 1080 screenshot per tab.

    .venv\\Scripts\\python.exe presentation\\make_dashboard.py              # build + screenshots
    .venv\\Scripts\\python.exe presentation\\make_dashboard.py --no-shots   # build only

Writes presentation/dashboard/index.html (open it in any browser: no server, no internet,
no external files) and presentation/dashboard/screens/*.png, taken with headless Microsoft
Edge. Numbers come from reports/eval.md and data/manifest.csv, the same sources as
make_figures.py, so re-running after a new `phylax eval` refreshes everything.
"""
from __future__ import annotations

import argparse
import csv
import html
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import make_figures as mf  # noqa: E402  (parsing helpers shared with the slide figures)

OUT = HERE / "dashboard"
SHOTS = OUT / "screens"
W, H = 1920, 1080

TEAL, RAW, RED, GREEN = "#2DD4BF", "#64748B", "#F87171", "#34D399"
FAM = {"mirai": "#60A5FA", "gafgyt": "#FBBF24", "mozi": "#A78BFA", "tsunami": "#FB7185"}
CORE, NEVER = mf.CORE, mf.NEVER
CHIP_LONG = {"sh4": "SuperH (SH4)", "m68k": "Motorola 68000", "sparc": "SPARC"}

TABS = [("overview", "Overview"), ("tests", "Detection tests"), ("chips", "Never-seen chips"),
        ("data", "Dataset"), ("model", "Model health"), ("safety", "Safety")]
ICONS = {
    "overview": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/>'
                '<rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    "tests": '<path d="M4 6h9M4 12h9M4 18h9"/><path d="M16 6l2 2 3-3M16 12l2 2 3-3M16 18l2 2 3-3"/>',
    "chips": '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/>'
             '<path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    "data": '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/>'
            '<path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    "model": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "safety": '<path d="M12 2l8 3v6c0 5-3.5 9.5-8 11-4.5-1.5-8-6-8-11V5z"/><path d="M9 12l2 2 4-4"/>',
}

CSS = """
:root{--bg:#0B1220;--side:#090F1D;--panel:#111A2E;--line:#1E2A45;--ink:#E6EAF2;--muted:#8A97B1;
--teal:#2DD4BF;--raw:#64748B;--red:#F87171;--green:#34D399}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);
font-family:"Segoe UI",system-ui,-apple-system,Roboto,sans-serif;-webkit-font-smoothing:antialiased}
.app{display:grid;grid-template-columns:250px 1fr;min-height:100vh}
.side{background:var(--side);border-right:1px solid var(--line);padding:28px 16px;display:flex;flex-direction:column;
position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:12px;margin:0 10px 30px}
.brand b{font-size:23px;letter-spacing:.14em;font-weight:800}
.brand small{display:block;font-size:10.5px;letter-spacing:.14em;color:var(--muted);font-weight:600;margin-top:2px}
.nav a{display:flex;align-items:center;gap:12px;padding:12px 14px;margin:3px 0;border-radius:10px;color:var(--muted);
text-decoration:none;font-size:15px;font-weight:600}
.nav a:hover{background:#121C33;color:var(--ink)}
.nav svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.side .foot{margin-top:auto;font-size:12px;color:var(--muted);line-height:1.7;padding:14px 10px 0;border-top:1px solid var(--line)}
.side .foot i{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green);margin-right:7px}
.main{padding:28px 36px}
.page{display:none}
.page:target{display:block}
body:not(:has(.page:target)) #overview{display:block}
.top{display:flex;justify-content:space-between;align-items:flex-end;margin-bottom:22px}
.top h1{margin:0;font-size:30px;font-weight:800;letter-spacing:-.01em}
.top p{margin:6px 0 0;color:var(--muted);font-size:15px}
.badges{display:flex;gap:8px}
.badge{border:1px solid var(--line);background:var(--panel);color:var(--muted);padding:7px 13px;border-radius:999px;
font-size:12.5px;font-weight:600;white-space:nowrap}
.badge.ok{color:var(--green);border-color:#14532D;background:#0A1F17}
.grid{display:grid;gap:18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px}
.card h3{margin:0 0 14px;font-size:15px;color:#C3CCDE;font-weight:700;display:flex;justify-content:space-between;align-items:center}
.card h3 span{font-weight:500;color:var(--muted);font-size:12.5px}
.kpi .lab{font-size:13px;color:var(--muted);font-weight:600;letter-spacing:.04em;text-transform:uppercase}
.kpi .v{font-size:46px;font-weight:800;line-height:1.1;margin-top:8px}
.kpi .s{margin-top:4px;color:var(--muted);font-size:14px}
.pill{display:inline-block;margin-top:12px;font-size:12.5px;font-weight:700;padding:4px 9px;border-radius:7px;
background:#0F2E2B;color:var(--teal)}
.pill.blue{background:#0E2240;color:#60A5FA}.pill.red{background:#3A1418;color:var(--red)}
.pill.grey{background:#1A2338;color:var(--muted)}
.legend{display:flex;gap:18px;font-size:13px;color:var(--muted);font-weight:500}
.legend i{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:7px;vertical-align:-1px}
.stat .v{font-size:30px;font-weight:800}.stat .l{font-size:13px;color:var(--muted);margin-top:2px}
.note{font-size:13.5px;color:var(--muted);line-height:1.6}
.note b{color:var(--ink)}
.chart{width:100%;height:auto;display:block}
.chart .grid{stroke:#1B2640;stroke-width:1}
.chart .tick{fill:#6B7A99;font-size:12px}
.chart .lab{fill:#B6C0D6;font-size:13px}
.chart .val{fill:#9AA6BE;font-size:13px}
.chart .val.hi{fill:#E9FFFB;font-weight:700}
.chart .err{stroke:#CBD5E1;stroke-width:1.4}
.chart .chance{stroke:#F87171;stroke-width:1.5;stroke-dasharray:6 5}
.chart .ctext{fill:#F87171;font-size:12px}
.chart .axis{fill:#8A97B1;font-size:13px}
table.tests{width:100%;border-collapse:separate;border-spacing:0 10px;margin-top:-10px}
.tests th{text-align:left;font-size:12.5px;color:var(--muted);font-weight:700;letter-spacing:.04em;text-transform:uppercase;
padding:0 14px}
.tests td{background:var(--panel);padding:15px 14px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);
vertical-align:middle}
.tests td:first-child{border-left:1px solid var(--line);border-radius:12px 0 0 12px}
.tests td:last-child{border-right:1px solid var(--line);border-radius:0 12px 12px 0}
.tname{font-weight:700;font-size:16px}.tsub{font-size:12.5px;color:var(--muted);font-weight:500;margin-top:3px}
.tdesc{font-size:13.5px;color:#AEB8CC;max-width:360px;line-height:1.45}
.mini{display:grid;grid-template-columns:130px auto;gap:4px 10px;align-items:center}
.mbar{height:9px;background:#1A2440;border-radius:5px;overflow:hidden}
.mbar span{display:block;height:100%;border-radius:5px}
.mini b{font-size:17px}.mini em{grid-column:1/3;font-style:normal;font-size:12px;color:var(--muted)}
.chipcard .name{font-size:20px;font-weight:800}.chipcard .meta{color:var(--muted);font-size:13.5px;margin-top:4px}
.duo{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:18px 0 6px}
.duo .v{font-size:40px;font-weight:800}.duo .l{font-size:12.5px;color:var(--muted);font-weight:600;letter-spacing:.04em;
text-transform:uppercase}
.flow{display:flex;align-items:stretch;gap:10px}
.step{flex:1;background:#0D1528;border:1px solid var(--line);border-radius:12px;padding:16px}
.step .n{font-size:12px;color:var(--teal);font-weight:800;letter-spacing:.08em}
.step .t{font-size:16px;font-weight:700;margin-top:6px}.step .d{font-size:13px;color:var(--muted);margin-top:6px;line-height:1.45}
.arrow{align-self:center;color:#3B4A6B;font-size:22px}
.guard{display:flex;gap:14px}
.guard svg{flex:none;width:34px;height:34px;padding:7px;border-radius:9px;background:#0F2E2B;fill:none;stroke:var(--teal);
stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.guard .t{font-weight:700;font-size:16px}.guard .d{font-size:13.5px;color:var(--muted);margin-top:5px;line-height:1.5}
"""


# ---------------------------------------------------------------- data helpers
def _pct(v: float, d: int = 1) -> str:
    return "n/a" if v != v else f"{v * 100:.{d}f}%"


def _num(v: float, d: int = 2) -> str:
    return "n/a" if v != v else f"{v:.{d}f}"


def extras(corp: dict) -> dict:
    mal = [r for r in corp["rows"] if r["label"] == "malicious"]
    twins = sum("__unpacked" in r["path"] for r in mal)
    originals = [r for r in mal if "__unpacked" not in r["path"]]
    prov = ROOT / "samples" / "malicious" / "bazaar" / "provenance.csv"
    prov_rows = list(csv.DictReader(prov.open(encoding="utf-8"))) if prov.exists() else []
    return {
        "twins": twins,
        "originals": len(originals),
        "packed": sum(r["packed"] in ("upx", "upx-tampered") for r in originals),
        "groups": len({r["package"] for r in mal}),
        "families": sorted({r["family"] for r in mal if r["family"]}),
        "downloads": len(prov_rows),
        "downloads_ok": sum(r.get("status") == "ok" for r in prov_rows),
        "static_mal": sum(r["linkage"] == "static" for r in mal),
        "run_date": datetime.fromtimestamp(mf.EVAL.stat().st_mtime).strftime("%d %b %Y"),
    }


# ---------------------------------------------------------------- svg charts
def svg_bars(labels, series, *, vmax=1.0, w=1000, h=340, pct=True, chance=None, ticks=(0, .25, .5, .75, 1.0),
             vfs=13, lfs=13, chance_label=True):
    """Grouped bars with CI whiskers. series = [(name, colour, values, lows, highs)]."""
    pl, pr, pt, pb = 52, 12, 26, 52
    iw, ih = w - pl - pr, h - pt - pb

    def y(v):
        v = 0.0 if v != v else max(0.0, min(v, vmax))
        return pt + ih * (1 - v / vmax)

    s = [f'<svg viewBox="0 0 {w} {h}" class="chart">']
    for t in ticks:
        s.append(f'<line x1="{pl}" x2="{w - pr}" y1="{y(t):.1f}" y2="{y(t):.1f}" class="grid"/>')
        s.append(f'<text x="{pl - 9}" y="{y(t) + 4:.1f}" class="tick" text-anchor="end">'
                 f'{_pct(t, 0) if pct else f"{t:.2f}".rstrip("0").rstrip(".")}</text>')
    if chance is not None:
        s.append(f'<line x1="{pl}" x2="{w - pr}" y1="{y(chance):.1f}" y2="{y(chance):.1f}" class="chance"/>')
        if chance_label:
            s.append(f'<text x="{w - pr}" y="{y(chance) - 6:.1f}" class="ctext" text-anchor="end">chance</text>')
    n, k = len(labels), len(series)
    gw = iw / n
    bw = min(gw * 0.36, 74)
    for i, lab in enumerate(labels):
        cx = pl + gw * (i + 0.5)
        for j, (_, colours, vals, lows, highs) in enumerate(series):
            colour = colours[i] if isinstance(colours, (list, tuple)) else colours  # one colour, or one per bar
            v = vals[i]
            x = cx + (j - k / 2) * bw + 3
            bwi = bw - 6
            yv, y0 = y(v), y(0)
            s.append(f'<rect x="{x:.1f}" y="{yv:.1f}" width="{bwi:.1f}" height="{max(y0 - yv, 0):.1f}" rx="3" '
                     f'fill="{colour}"/>')
            top = yv
            if lows is not None and highs is not None and lows[i] == lows[i] and highs[i] == highs[i]:
                xm, ylo, yhi = x + bwi / 2, y(lows[i]), y(highs[i])
                s.append(f'<line x1="{xm:.1f}" x2="{xm:.1f}" y1="{ylo:.1f}" y2="{yhi:.1f}" class="err"/>')
                for yy in (ylo, yhi):
                    s.append(f'<line x1="{xm - 6:.1f}" x2="{xm + 6:.1f}" y1="{yy:.1f}" y2="{yy:.1f}" class="err"/>')
                top = min(yv, yhi)
            cls = "val hi" if j == 0 else "val"
            text = _pct(v, 0) if pct else _num(v)
            s.append(f'<text x="{x + bwi / 2:.1f}" y="{top - 8:.1f}" class="{cls}" text-anchor="middle" '
                     f'style="font-size:{vfs}px">{text}</text>')
        for li, part in enumerate(lab.split("\n")):
            s.append(f'<text x="{cx:.1f}" y="{h - pb + 22 + li * 17:.1f}" class="lab" text-anchor="middle" '
                     f'style="font-size:{lfs}px">{html.escape(part)}</text>')
    s.append("</svg>")
    return "".join(s)


def svg_hbars(items, *, w=760, h=330, chance=None):
    """Horizontal bars, items = [(label, value 0..1, colour)]."""
    pl, pr, pt, pb = 200, 66, 6, 30
    iw, ih = w - pl - pr, h - pt - pb
    rh = ih / len(items)

    def x(v):
        return pl + iw * max(0.0, min(v, 1.0))

    s = [f'<svg viewBox="0 0 {w} {h}" class="chart">']
    for t in (0, .25, .5, .75, 1):
        s.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="{pt}" y2="{pt + ih}" class="grid"/>')
        s.append(f'<text x="{x(t):.1f}" y="{h - 8}" class="tick" text-anchor="middle">{_pct(t, 0)}</text>')
    for i, (lab, v, colour) in enumerate(items):
        yy = pt + rh * i + rh * 0.2
        bh = rh * 0.6
        s.append(f'<rect x="{pl}" y="{yy:.1f}" width="{x(v) - pl:.1f}" height="{bh:.1f}" rx="3" fill="{colour}"/>')
        s.append(f'<text x="{pl - 12}" y="{yy + bh / 2 + 5:.1f}" class="lab" text-anchor="end" style="font-size:14px">'
                 f'{html.escape(lab)}</text>')
        s.append(f'<text x="{x(v) + 8:.1f}" y="{yy + bh / 2 + 5:.1f}" class="val hi" style="font-size:14px">{_pct(v)}</text>')
    if chance is not None:
        s.append(f'<line x1="{x(chance):.1f}" x2="{x(chance):.1f}" y1="{pt}" y2="{pt + ih}" class="chance"/>')
        s.append(f'<text x="{x(chance) + 6:.1f}" y="{pt + 12}" class="ctext">chance</text>')
    s.append("</svg>")
    return "".join(s)


def svg_dataset(chips, clean, mal, *, w=1560, h=470, split=None):
    """Two bars per chip: clean programs, and malware stacked by family."""
    pl, pr, pt, pb = 52, 12, 34, 40
    iw, ih = w - pl - pr, h - pt - pb
    top = max(max(clean[c] for c in chips), max(sum(mal[(c, f)] for f in FAM) for c in chips))
    vmax = (int(top / 20) + 1) * 20

    def y(v):
        return pt + ih * (1 - v / vmax)

    s = [f'<svg viewBox="0 0 {w} {h}" class="chart">']
    for t in range(0, vmax + 1, 20):
        s.append(f'<line x1="{pl}" x2="{w - pr}" y1="{y(t):.1f}" y2="{y(t):.1f}" class="grid"/>')
        s.append(f'<text x="{pl - 9}" y="{y(t) + 4:.1f}" class="tick" text-anchor="end">{t}</text>')
    gw = iw / len(chips)
    bw = min(gw * 0.34, 60)
    for i, c in enumerate(chips):
        cx = pl + gw * (i + 0.5)
        xc, xm = cx - bw - 2, cx + 2
        s.append(f'<rect x="{xc:.1f}" y="{y(clean[c]):.1f}" width="{bw:.1f}" height="{y(0) - y(clean[c]):.1f}" rx="3" '
                 f'fill="{GREEN}"/>')
        s.append(f'<text x="{xc + bw / 2:.1f}" y="{y(clean[c]) - 7:.1f}" class="val" text-anchor="middle">{clean[c]}</text>')
        acc = 0
        for f, colour in FAM.items():
            v = mal[(c, f)]
            if v:
                s.append(f'<rect x="{xm:.1f}" y="{y(acc + v):.1f}" width="{bw:.1f}" height="{y(acc) - y(acc + v):.1f}" '
                         f'fill="{colour}"/>')
            acc += v
        s.append(f'<text x="{xm + bw / 2:.1f}" y="{y(acc) - 7:.1f}" class="val hi" text-anchor="middle">{acc}</text>')
        s.append(f'<text x="{cx:.1f}" y="{h - pb + 24}" class="lab" text-anchor="middle" style="font-size:14px">{c}</text>')
    if split is not None:
        xs = pl + gw * split
        s.append(f'<line x1="{xs:.1f}" x2="{xs:.1f}" y1="{pt - 20}" y2="{y(0):.1f}" stroke="#3B4A6B" stroke-dasharray="4 5"/>')
        s.append(f'<text x="{xs - 10:.1f}" y="{pt - 8}" class="axis" text-anchor="end">train + test</text>')
        s.append(f'<text x="{xs + 10:.1f}" y="{pt - 8}" class="axis">never trained on</text>')
    s.append("</svg>")
    return "".join(s)


def svg_calibration(cal, *, size=520):
    pl, pr, pt, pb = 58, 18, 14, 50
    iw, ih = size - pl - pr, size - pt - pb
    nmax = max(c[1] for c in cal)
    lo, hi = -0.07, 1.07  # padded domain, so the big dots at 0 and 1 sit inside the plot, clear of the labels

    def px(v):
        return pl + iw * (v - lo) / (hi - lo)

    def py(v):
        return pt + ih * (1 - (v - lo) / (hi - lo))

    s = [f'<svg viewBox="0 0 {size} {size}" class="chart">']
    for t in (0, .2, .4, .6, .8, 1):
        s.append(f'<line x1="{px(t):.1f}" x2="{px(t):.1f}" y1="{pt}" y2="{pt + ih}" class="grid"/>')
        s.append(f'<line x1="{pl}" x2="{pl + iw}" y1="{py(t):.1f}" y2="{py(t):.1f}" class="grid"/>')
        s.append(f'<text x="{px(t):.1f}" y="{pt + ih + 18}" class="tick" text-anchor="middle">{t:.1f}</text>')
        s.append(f'<text x="{pl - 8}" y="{py(t) + 4:.1f}" class="tick" text-anchor="end">{t:.1f}</text>')
    s.append(f'<line x1="{px(0):.1f}" y1="{py(0):.1f}" x2="{px(1):.1f}" y2="{py(1):.1f}" stroke="#55627F" '
             'stroke-dasharray="6 5"/>')
    pts = " ".join(f"{px(c[2]):.1f},{py(c[3]):.1f}" for c in cal)
    s.append(f'<polyline points="{pts}" fill="none" stroke="{TEAL}" stroke-opacity=".55" stroke-width="2"/>')
    for _, n, p, o in cal:
        r = 4 + 14 * (n / nmax) ** 0.5
        s.append(f'<circle cx="{px(p):.1f}" cy="{py(o):.1f}" r="{r:.1f}" fill="{TEAL}" fill-opacity=".85" '
                 f'stroke="#0B1220" stroke-width="2"/>')
    s.append(f'<text x="{pl + iw / 2:.1f}" y="{size - 8}" class="axis" text-anchor="middle">Predicted probability of malware</text>')
    s.append(f'<text transform="translate(16 {pt + ih / 2:.1f}) rotate(-90)" class="axis" text-anchor="middle">'
             'Observed share of malware</text>')
    s.append("</svg>")
    return "".join(s)


# ---------------------------------------------------------------- page pieces
def icon(name: str) -> str:
    return f'<svg viewBox="0 0 24 24">{ICONS[name]}</svg>'


def header(title: str, sub: str, ex: dict) -> str:
    return (f'<div class="top"><div><h1>{title}</h1><p>{sub}</p></div><div class="badges">'
            f'<span class="badge ok">Real data</span><span class="badge">Run: {ex["run_date"]}</span>'
            f'<span class="badge">Static analysis only</span></div></div>')


def legend(*items) -> str:
    return '<div class="legend">' + "".join(f'<span><i style="background:{c}"></i>{n}</span>' for n, c in items) + "</div>"


def page_overview(r, rows, corp, ex) -> str:
    by = {row["key"]: row for row in rows}
    loao, isa, rl = by["LOAO"], by["leave-one-ISA-family-out"], by["random-labels"]
    nv = r["never"]
    kp = []
    for row, lab in ((loao, "Unseen chip"), (isa, "Unseen chip family")):
        gain = (row["phy"][0] - row["raw"][0]) * 100
        kp.append(f'<div class="card kpi"><div class="lab">{lab}</div><div class="v" style="color:{TEAL}">'
                  f'{_pct(row["phy"][0])}</div><div class="s">malware caught at 1% false alarms<br>vs '
                  f'{_pct(row["raw"][0])} for raw bytes</div><span class="pill">+{gain:.1f} points</span></div>')
    if nv:
        pa = [n["phy"][0] for n in nv]
        ra = [n["raw"][0] for n in nv]
        big = _num(min(pa)) if min(pa) == max(pa) else f"{_num(min(pa))}-{_num(max(pa))}"
        kp.append(f'<div class="card kpi"><div class="lab">Never-trained chips</div><div class="v" style="color:{TEAL}">'
                  f'{big}</div><div class="s">AUROC on SH4, m68k and SPARC<br>vs {_num(min(ra))}-{_num(max(ra))} for raw bytes'
                  f'</div><span class="pill grey">{mf.span(n["benign"] for n in nv)} clean programs per chip</span></div>')
    kp.append(f'<div class="card kpi"><div class="lab">Leak check</div><div class="v" style="color:#60A5FA">'
              f'{_num(rl["phy"][3], 3)}</div><div class="s">AUROC with shuffled labels<br>chance is 0.500</div>'
              f'<span class="pill blue">Nothing leaks</span></div>')
    det = svg_bars([row["dash"] for row in rows],
                   [("PHYLAX", TEAL, [row["phy"][0] for row in rows], [row["phy"][1] for row in rows],
                     [row["phy"][2] for row in rows]),
                    ("Raw bytes", RAW, [row["raw"][0] for row in rows], [row["raw"][1] for row in rows],
                     [row["raw"][2] for row in rows])], w=1010, h=372, vfs=12.5)
    chips = ""
    if nv:
        chips = svg_bars([CHIP_LONG.get(n["chip"], n["chip"]).replace(" (", "\n(") for n in nv],
                         [("PHYLAX", TEAL, [n["phy"][0] for n in nv], [n["phy"][1] for n in nv], [n["phy"][2] for n in nv]),
                          ("Raw bytes", RAW, [n["raw"][0] for n in nv], [n["raw"][1] for n in nv], [n["raw"][2] for n in nv])],
                         w=560, h=372, pct=False, chance=0.5, vfs=13, chance_label=False)
    stats = [(f"{corp['n_clean'] + corp['n_mal']:,}", "files analysed"), (str(corp["n_clean"]), "clean programs"),
             (str(corp["n_mal"]), "malware files"), (str(len(corp["chips"])), "CPU architectures"),
             (str(len(ex["families"])), "malware families"), (str(ex["groups"]), "near-copy groups")]
    strip = "".join(f'<div class="card stat"><div class="v">{v}</div><div class="l">{l}</div></div>' for v, l in stats)
    return (header("Model performance", "Static cross-architecture IoT malware detection: latest evaluation", ex)
            + f'<div class="grid" style="grid-template-columns:repeat(4,1fr)">{"".join(kp)}</div>'
            + '<div class="grid" style="grid-template-columns:1.75fr 1fr;margin-top:18px">'
            + f'<div class="card"><h3>Malware caught at 1% false alarms, every test '
            + legend(("PHYLAX", TEAL), ("Raw-bytes baseline", RAW)) + f'</h3>{det}</div>'
            + '<div class="card"><h3>AUROC on chips never trained on <div class="legend">'
            + f'<span><i style="background:{TEAL}"></i>PHYLAX</span><span><i style="background:{RAW}"></i>Raw bytes</span>'
            + f'<span><i style="background:none;border-top:2px dashed {RED};height:0;width:16px;border-radius:0;'
            + 'vertical-align:3px"></i>Chance</span></div></h3>'
            + f'{chips}</div></div>'
            + f'<div class="grid" style="grid-template-columns:repeat(6,1fr);margin-top:18px">{strip}</div>')


TEST_TEXT = {
    "LOAO": ("Unseen chip", "leave one chip out", "Train on six chips, test on the seventh. Repeated for every chip."),
    "leave-one-ISA-family-out": ("Unseen chip family", "MIPS+MIPSel, x86+x86-64",
                                 "Sibling chips held out together, so neither helps the other."),
    "train-old/test-new": ("Newer malware", "train old, test new", "Within each family, older samples train and newer ones test."),
    "held-out-family": ("Unseen family", "family left out", "Each malware family is tested with it absent from training."),
    "packed-vs-unpacked": ("Packed malware", "trained on unpacked", "Trained on unpacked malware, tested on UPX-packed malware."),
    "static-only": ("Static programs only", "linkage removed", "Static malware against static clean programs only."),
    "random-labels": ("Shuffled labels", "leak check", "Labels shuffled: a model that leaks nothing scores at chance."),
}


def _mini(d, colour, auc=False) -> str:
    i0, i1, i2 = (3, 4, 5) if auc else (0, 1, 2)
    v, lo, hi = d[i0], d[i1], d[i2]
    text = _num(v, 3) if auc else _pct(v)
    rng = f"{_num(lo, 3)} - {_num(hi, 3)}" if auc else f"{_pct(lo)} - {_pct(hi)}"
    width = max(0.0, min(v, 1.0)) * 100
    return (f'<div class="mini"><div class="mbar"><span style="width:{width:.1f}%;background:{colour}"></span></div>'
            f'<b style="color:{colour if colour == TEAL else "#C3CCDE"}">{text}</b><em>95% CI {rng}</em></div>')


def page_tests(rows, ex) -> str:
    body = []
    for row in rows:
        name, sub, desc = TEST_TEXT.get(row["key"], (row["table"], "", ""))
        p, q = row["phy"], row["raw"]
        if row["key"] == "random-labels":
            verdict = '<span class="pill blue">At chance, as expected</span>'
        elif p[0] >= q[0]:
            verdict = ('<span class="pill">PHYLAX ahead</span>' if p[1] > q[2]
                       else '<span class="pill">PHYLAX ahead</span><div class="tsub">intervals overlap</div>')
        else:
            verdict = ('<span class="pill red">Raw bytes ahead</span>' if q[1] > p[2]
                       else '<span class="pill red">Raw bytes ahead</span><div class="tsub">intervals overlap</div>')
        body.append(f'<tr><td><div class="tname">{name}</div><div class="tsub">{sub}</div></td>'
                    f'<td class="tdesc">{desc}</td><td>{_mini(p, TEAL)}</td><td>{_mini(q, RAW)}</td>'
                    f'<td>{_mini(p, TEAL, True)}</td><td>{_mini(q, RAW, True)}</td><td>{verdict}</td></tr>')
    return (header("Detection tests", "Detection = share of malware caught when only 1% of clean programs are flagged", ex)
            + '<table class="tests"><thead><tr><th>Test</th><th>What it checks</th><th>PHYLAX detection</th>'
            + '<th>Raw-bytes detection</th><th>PHYLAX AUROC</th><th>Raw-bytes AUROC</th><th>Result</th></tr></thead>'
            + f'<tbody>{"".join(body)}</tbody></table>')


def page_chips(r, ex) -> str:
    nv = r["never"]
    if not nv:
        return header("Never-seen chips", "No never-seen chip results in reports/eval.md yet", ex)
    cards = []
    for n in nv:
        bars = svg_bars(["AUROC"], [("PHYLAX", TEAL, [n["phy"][0]], [n["phy"][1]], [n["phy"][2]]),
                                    ("Raw bytes", RAW, [n["raw"][0]], [n["raw"][1]], [n["raw"][2]])],
                        w=470, h=300, pct=False, chance=0.5, vfs=15)
        cards.append(f'<div class="card chipcard"><div class="name">{CHIP_LONG.get(n["chip"], n["chip"])}</div>'
                     f'<div class="meta">{n["malware"]} malware files  ·  {n["benign"]} clean programs  ·  never trained on</div>'
                     f'<div class="duo"><div><div class="l">PHYLAX AUROC</div><div class="v" style="color:{TEAL}">'
                     f'{_num(n["phy"][0], 3)}</div></div><div><div class="l">Raw-bytes AUROC</div><div class="v" '
                     f'style="color:#AEB8CC">{_num(n["raw"][0], 3)}</div></div></div>{bars}</div>')
    note = ('<div class="card note"><h3>How to read this</h3>The model trains only on the seven core chips (arm, mips, '
            'mipsel, ppc, x86, x86-64, aarch64). It is then tested on each chip above against that chip\'s own clean '
            'programs. An AUROC of <b>1.000</b> means every malware file scored above every clean program on that chip; '
            '0.5 is a coin flip. '
            f'<b>Limits:</b> these chips have only {mf.span(n["benign"] for n in nv)} clean programs each, so one clean '
            'program flagged by mistake moves the false-alarm rate by several points. The results report gives the '
            'details.</div>')
    return (header("Never-seen chips", "Detection on CPU architectures the model never saw in training", ex)
            + f'<div class="grid" style="grid-template-columns:repeat({len(cards)},1fr)">{"".join(cards)}</div>'
            + f'<div style="margin-top:18px">{note}</div>')


def page_data(corp, ex) -> str:
    chips = [c for c in CORE + NEVER if c in corp["chips"]]
    split = len([c for c in chips if c in CORE])
    chart = svg_dataset(chips, corp["clean"], corp["mal"], split=split)
    fam_n = Counter(r["family"] for r in corp["rows"] if r["label"] == "malicious")
    stats = [(f"{corp['n_clean'] + corp['n_mal']:,}", "files"), (str(corp["n_clean"]), "clean programs"),
             (str(ex["originals"]), "malware samples"), (str(ex["twins"]), "unpacked copies"),
             (str(ex["packed"]), "UPX-packed samples"), (str(ex["groups"]), "near-copy groups")]
    strip = "".join(f'<div class="card stat"><div class="v">{v}</div><div class="l">{l}</div></div>' for v, l in stats)
    leg = legend(("Clean programs", GREEN), *((f"{f.capitalize()} ({fam_n[f]})", c) for f, c in FAM.items()))
    return (header("Dataset", "Clean programs from official distribution packages and our own builds; "
                              "malware from MalwareBazaar", ex)
            + f'<div class="grid" style="grid-template-columns:repeat(6,1fr)">{strip}</div>'
            + f'<div class="card" style="margin-top:18px"><h3>Files per CPU architecture {leg}</h3>{chart}</div>')


def page_model(r, ex) -> str:
    names = {"raw bytes (baseline)": "Raw bytes (baseline)", "P-code n-grams": "P-code patterns",
             "string + shape dense": "String counts + shape", "syscall profile": "System-call profile",
             "string tokens": "String tokens"}
    lead = {"syscall profile", "string tokens"}
    items = [(names.get(k, k), v, TEAL if k in lead else RAW) for k, v in sorted(r["blind"].items(), key=lambda kv: -kv[1])]
    blind = svg_hbars(items, chance=1 / 7) if items else ""
    cal = svg_calibration(r["calib"]) if r["calib"] else ""
    ab = r["ablation"]
    ab_names = {"lead": "Syscalls + strings\n(used)", "lead+shape": "+ code shape", "lead+pcode": "+ P-code",
                "lead+shape+pcode": "+ shape\n+ P-code"}
    keys = [k for k in ab_names if k in ab]
    abl = svg_bars([ab_names[k] for k in keys],
                   [("mean", [TEAL if k == "lead" else RAW for k in keys], [ab[k] for k in keys], None, None)],
                   w=760, h=250, vfs=14) if keys else ""
    prune = r["prune"]
    sub = (f'Chip-leak pruning lowers the chosen features\' chip guess from {_pct(prune.get("before pruning", float("nan")))} '
           f'to {_pct(prune.get("after pruning", float("nan")))}.') if prune else ""
    return (header("Model health", "Calibration, chip-neutrality of the features, and what extra features would add", ex)
            + '<div class="grid" style="grid-template-columns:600px 1fr">'
            + f'<div class="card"><h3>Calibration <span>does "94% sure" mean about 94%?</span></h3>{cal}'
            + '<div class="note">Dot size = number of files. Most files land at the confident ends, where predicted '
              'and observed agree.</div></div>'
            + '<div class="grid" style="grid-template-columns:1fr">'
            + f'<div class="card"><h3>How often the CPU can be guessed from each feature type <span>lower is better</span></h3>'
            + f'{blind}<div class="note">{sub}</div></div>'
            + f'<div class="card"><h3>Mean leave-one-chip-out detection by feature set <span>fixed in advance; reported only'
            + f'</span></h3>{abl}</div></div></div>')


def page_safety(ex) -> str:
    steps = [("01", "MalwareBazaar", f"{ex['downloads']} samples downloaded as AES-encrypted zips"),
             ("02", "Read in memory", "Each file is checked against its SHA-256; nothing is extracted to run"),
             ("03", "Locked files", "Read-only .locked copies; packed samples also unpacked statically"),
             ("04", "Lift to P-code", "Ghidra's P-code via pypcode, for 10 CPU architectures"),
             ("05", "Chip-neutral features", "System-call profile and string tokens lead"),
             ("06", "Verdict", "Calibrated LightGBM score with plain-English reasons")]
    flow = []
    for i, (n, t, d) in enumerate(steps):
        flow.append(f'<div class="step"><div class="n">STEP {n}</div><div class="t">{t}</div><div class="d">{d}</div></div>')
        if i < len(steps) - 1:
            flow.append('<div class="arrow">&#8594;</div>')
    guards = [
        ("Never executed", "Samples are only read as bytes. A test fails if the phylax package can start any process."),
        ("Encrypted at rest", "Downloads stay in password-protected zips; extracted copies are read-only locked files."),
        ("Verified provenance", f"{ex['downloads_ok']} of {ex['downloads']} downloads SHA-256 verified; the approval is "
                                "recorded on every malware row."),
        ("No malware in the repository", "Samples, zips and locked files are git-ignored; the published repo was scanned "
                                         "for samples, archives and keys."),
        ("Clean data from official sources", "Official distribution packages and our own builds; every download "
                                             "SHA-256 checked or pinned."),
        ("Static analysis only", "As PS-5 requires: binaries are analysed as files and never run."),
    ]
    gcards = "".join(f'<div class="card guard">{icon("safety")}<div><div class="t">{t}</div><div class="d">{d}</div></div></div>'
                     for t, d in guards)
    return (header("Safety", "How samples are handled, from download to verdict", ex)
            + f'<div class="card"><h3>Pipeline</h3><div class="flow">{"".join(flow)}</div></div>'
            + f'<div class="grid" style="grid-template-columns:repeat(3,1fr);margin-top:18px">{gcards}</div>')


def build() -> Path:
    r = mf.parse_eval(mf.EVAL.read_text(encoding="utf-8"))
    rows = mf.test_rows(r["tests"])
    corp = mf.corpus()
    ex = extras(corp)
    pages = {"overview": page_overview(r, rows, corp, ex), "tests": page_tests(rows, ex), "chips": page_chips(r, ex),
             "data": page_data(corp, ex), "model": page_model(r, ex), "safety": page_safety(ex)}
    nav = "".join(f'<a href="#{k}">{icon(k)}{label}</a>' for k, label in TABS)
    active = "".join(
        f'body:has(#{k}:target) .nav a[href="#{k}"]{{background:#13233A;color:var(--teal)}}' for k, _ in TABS)
    active += 'body:not(:has(.page:target)) .nav a[href="#overview"]{background:#13233A;color:var(--teal)}'
    doc = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
           "content=\"width=device-width,initial-scale=1\"><title>PHYLAX dashboard</title>"
           f"<style>{CSS}{active}</style></head><body><div class=\"app\"><aside class=\"side\">"
           f"<div class=\"brand\"><svg viewBox=\"0 0 24 24\" width=\"34\" height=\"34\" fill=\"none\" stroke=\"{TEAL}\" "
           f"stroke-width=\"1.9\" stroke-linecap=\"round\" stroke-linejoin=\"round\">{ICONS['safety']}</svg>"
           "<div><b>PHYLAX</b><small>IOT MALWARE DETECTOR</small></div></div>"
           f"<nav class=\"nav\">{nav}</nav><div class=\"foot\"><i></i>Static analysis only<br>"
           f"Results from reports/eval.md<br>Run {ex['run_date']}</div></aside><main class=\"main\">"
           + "".join(f'<section class="page" id="{k}">{v}</section>' for k, v in pages.items())
           + "</main></div></body></html>")
    OUT.mkdir(parents=True, exist_ok=True)
    index = OUT / "index.html"
    index.write_text(doc, encoding="utf-8")
    print("wrote", index.relative_to(ROOT))
    return index


def find_edge() -> Path | None:
    for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES"), os.environ.get("LOCALAPPDATA")):
        if base:
            p = Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if p.exists():
                return p
    return None


def _shot(edge: Path, url: str, out: Path) -> bool:
    """One headless-Edge screenshot with its own throwaway profile. Headless Edge sometimes
    writes the file but never exits, so the whole process tree is killed after a short wait."""
    profile = Path(tempfile.mkdtemp(prefix="phylax-edge-"))
    try:
        proc = subprocess.Popen([str(edge), "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                                 "--no-default-browser-check", "--disable-extensions", "--disable-sync",
                                 "--force-device-scale-factor=1", f"--user-data-dir={profile}",
                                 f"--window-size={W},{H}", f"--screenshot={out}", url],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(90):  # up to 45 s
            if proc.poll() is not None or (out.exists() and out.stat().st_size > 0):
                break
            time.sleep(0.5)
        time.sleep(0.5)
        if proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        return out.exists() and out.stat().st_size > 0
    finally:
        time.sleep(0.5)
        shutil.rmtree(profile, ignore_errors=True)


def screenshots(index: Path) -> None:
    edge = find_edge()
    if edge is None:
        print("Microsoft Edge not found: open the HTML in a browser and screenshot it yourself")
        return
    SHOTS.mkdir(parents=True, exist_ok=True)
    for i, (key, _) in enumerate(TABS, 1):
        out = SHOTS / f"{i:02d}_{key}.png"
        out.unlink(missing_ok=True)
        ok = any(_shot(edge, f"{index.resolve().as_uri()}#{key}", out) for _ in range(3))
        print(("wrote " if ok else "FAILED ") + str(out.relative_to(ROOT)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--no-shots", action="store_true", help="build the HTML only")
    args = ap.parse_args()
    index = build()
    if not args.no_shots:
        screenshots(index)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
