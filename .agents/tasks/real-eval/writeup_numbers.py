"""Descriptive numbers for reports/week4_results.md (write-up step, iteration 1).

Read-only: reads data/manifest.csv, data/manifest.after-first-import.bak.csv,
samples/malicious/bazaar_elf/import_log.csv and label_qa.csv, and calls the
repo's own split builders (phylax.evaluation) on the manifest metadata with the
eval's seed (1337) to count the rows on each side of each test. It loads no
features, trains no model, reads no sample file and writes only its own output
file (writeup_numbers.out.txt next to this script).
"""
from __future__ import annotations

import csv
import io
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402

from phylax import dataset, evaluation  # noqa: E402

OUT = Path(__file__).with_name("writeup_numbers.out.txt")
buf = io.StringIO()


def p(*a):
    print(*a, file=buf)


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


rows = dataset.read_manifest(ROOT / "data" / "manifest.csv")
mal = [r for r in rows if r.label == "malicious"]
ben = [r for r in rows if r.label == "benign"]
log = read_csv(ROOT / "samples" / "malicious" / "bazaar_elf" / "import_log.csv")
qa = read_csv(ROOT / "samples" / "malicious" / "bazaar_elf" / "label_qa.csv")
first = read_csv(ROOT / "data" / "manifest.after-first-import.bak.csv")
CHIPS = ["arm", "mips", "mipsel", "ppc", "x86", "x86_64", "aarch64", "sh4", "m68k", "sparc"]
FAMS = ["mirai", "gafgyt", "mozi", "tsunami"]


def is_twin(r):
    return r.path.endswith("__unpacked.bin.locked")


def state(r):
    return "twin" if is_twin(r) else r.packed


p(f"manifest rows {len(rows)}: benign {len(ben)}, malicious {len(mal)}")
p(f"malicious originals {sum(not is_twin(r) for r in mal)}, twins {sum(is_twin(r) for r in mal)}")
p(f"twin packed values: {dict(Counter(r.packed for r in mal if is_twin(r)))}")

# ---- 1. chip x family x packed state
p("\n## chip x family x state (never packed 'none' / upx / upx-tampered / twin)")
c3 = Counter((r.chip, r.family, state(r)) for r in mal)
for chip in CHIPS:
    for fam in FAMS:
        vals = [c3[(chip, fam, s)] for s in ("none", "upx", "upx-tampered", "twin")]
        if sum(vals):
            p(f"  {chip:8s} {fam:8s} none {vals[0]:3d} upx {vals[1]:3d} upx-tampered {vals[2]:3d} "
              f"twin {vals[3]:3d} total {sum(vals):3d}")
p("family x state:")
for fam in FAMS:
    vals = [sum(v for (c, f, s), v in c3.items() if f == fam and s == st)
            for st in ("none", "upx", "upx-tampered", "twin")]
    p(f"  {fam:8s} none {vals[0]:3d} upx {vals[1]:3d} upx-tampered {vals[2]:3d} twin {vals[3]:3d} total {sum(vals):3d}")

# ---- 2. linkage by family, core vs never-seen
core = set(evaluation.CORE_CHIPS)
p("\n## dynamic malicious rows")
p(f"  all chips {sum(r.linkage == 'dynamic' for r in mal)}, core {sum(r.linkage == 'dynamic' and r.chip in core for r in mal)}")
p(f"  dynamic by family: {dict(Counter(r.family for r in mal if r.linkage == 'dynamic'))}")
p(f"  static core malicious {sum(r.linkage == 'static' and r.chip in core for r in mal)}; "
  f"static core benign {sum(r.linkage == 'static' and r.chip in core for r in ben)}")

# ---- 3. rows new since the first import (the static-PIE rows)
first_mal = {r["sha256"] for r in first if r["label"] == "malicious"}
first_ben = [r for r in first if r["label"] == "benign"]
new = [r for r in mal if r.sha256 not in first_mal]
gone = first_mal - {r.sha256 for r in mal}
p("\n## malicious rows not in data/manifest.after-first-import.bak.csv")
p(f"  first import: {len(first_mal)} malicious rows, {len(first_ben)} benign rows")
p(f"  new now: {len(new)} ({sum(is_twin(r) for r in new)} twins); first-import rows gone now: {len(gone)}")
p(f"  new by chip: {dict(Counter(r.chip for r in new))}")
p(f"  new by family: {dict(Counter(r.family for r in new))}")
p(f"  new by packed state: {dict(Counter(state(r) for r in new))}")
first_by_sha = {r["sha256"]: r for r in first}
same_meta = Counter()
for r in mal:
    f = first_by_sha.get(r.sha256)
    if f is None:
        continue
    same_meta["collected " + ("same" if f["collected"] == r.collected else f"{f['collected']}->{r.collected}")] += 1
    same_meta["package " + ("same" if f["package"] == r.package else "changed")] += 1
    same_meta["approval_ref " + ("same" if f["approval_ref"] == r.approval_ref else "changed")] += 1
p(f"  rows kept from the first import, metadata vs now: {dict(same_meta)}")
p(f"  first-import approval_ref values: {dict(Counter(r['approval_ref'] for r in first if r['label'] == 'malicious'))}")
p(f"  first-import package examples: {sorted({r['package'] for r in first if r['label'] == 'malicious'})[:5]}")

# ---- 4. sizes
def med_kb(xs):
    return f"{statistics.median(xs) / 1024:.0f} KB" if xs else "n/a"


p("\n## sizes (median)")
p(f"  malicious all {med_kb([r.size for r in mal])}; originals {med_kb([r.size for r in mal if not is_twin(r)])}")
for grp, chips in (("core", core), ("never-seen", {"sh4", "m68k", "sparc"})):
    p(f"  {grp}: malicious {med_kb([r.size for r in mal if r.chip in chips])}, "
      f"benign {med_kb([r.size for r in ben if r.chip in chips])}")
ns_ben = [r.size for r in ben if r.chip in {"sh4", "m68k", "sparc"}]
ns_mal = [r.size for r in mal if r.chip in {"sh4", "m68k", "sparc"}]
p(f"  never-seen benign size range {min(ns_ben)}..{max(ns_ben)} bytes; never-seen malicious max {max(ns_mal)} bytes; "
  f"never-seen malicious above the smallest never-seen benign: {sum(s > min(ns_ben) for s in ns_mal)} of {len(ns_mal)}")

# ---- 5. import log lists
p("\n## exclusions (import_log.csv)")
for r in sorted((r for r in log if r["status"] == "excluded"), key=lambda r: (r["reason"], r["mb_family"], r["sha256"])):
    p(f"  {r['sha256']} {r['mb_family']:8s} {r['signature']:8s} hdr-chip [{r['chip']}] first_seen {r['first_seen']} :: {r['reason']}")
p("\n## failed unpacks (import_log.csv)")
fails = sorted((r for r in log if r["unpack"].startswith("failed")), key=lambda r: (r["mb_family"], r["chip"], r["sha256"]))
for r in fails:
    p(f"  {r['sha256']} {r['mb_family']:8s} {r['chip']:8s} {r['packed']:13s} {r['group']} QA {r['qa_agreement']:8s} :: {r['unpack']}")
p(f"  count {len(fails)}; by family {dict(Counter(r['mb_family'] for r in fails))}; by chip {dict(Counter(r['chip'] for r in fails))}")
p(f"  QA of failed unpacks: {dict(Counter(r['qa_agreement'] for r in fails))}")
p("\n## twins identical to a selected original (import_log.csv)")
for r in sorted((r for r in log if r["twin"].startswith("identical")), key=lambda r: r["sha256"]):
    p(f"  {r['sha256']} {r['mb_family']:8s} {r['chip']:8s} {r['packed']:13s} -> {r['twin']}")
p("\n## unpack outcome by packer")
p("  " + str(dict(Counter((r["packed"], r["unpack"]) for r in log if r["status"] == "imported" and r["packed"] != "none"))))

# ---- 6. label QA
p("\n## label QA (label_qa.csv)")
p(f"  rows {len(qa)}; agreement {dict(Counter(r['agreement'] for r in qa))}")
for fam in FAMS:
    c = Counter(r["agreement"] for r in qa if r["mb_family"] == fam)
    v = Counter(r["verified_family"] or "(unclear)" for r in qa if r["mb_family"] == fam)
    p(f"  {fam:8s} ok {c['ok']:3d} mismatch {c['mismatch']:3d} unclear {c['unclear']:3d} | verified as {dict(sorted(v.items()))}")
log_by_sha = {r["sha256"]: r for r in log}
p("  agreement by chip:")
for chip in CHIPS:
    c = Counter(r["agreement"] for r in qa if log_by_sha[r["sha256"]]["chip"] == chip)
    p(f"    {chip:8s} ok {c['ok']:3d} mismatch {c['mismatch']:3d} unclear {c['unclear']:3d}")
p("  agreement by packed state of the original (unpack outcome):")
for key, c in sorted(Counter((log_by_sha[r["sha256"]]["packed"], "failed" if log_by_sha[r["sha256"]]["unpack"].startswith("failed") else log_by_sha[r["sha256"]]["unpack"], r["agreement"]) for r in qa).items()):
    p(f"    {key} {c}")
p("  evidence of tsunami rows verified as gafgyt:")
for ev, c in Counter(r["evidence"] for r in qa if r["mb_family"] == "tsunami" and r["verified_family"] == "gafgyt").most_common():
    p(f"    {c:3d}  {ev}")
generic = {"ping", "pong", "tcp", "udp", "std"}
tg = [r for r in qa if r["mb_family"] == "tsunami" and r["verified_family"] == "gafgyt"]
p(f"    tsunami->gafgyt rows whose gafgyt evidence is only the 5 generic words: "
  f"{sum(set(r['evidence'].split(';')) <= generic for r in tg)} of {len(tg)}")
p("  evidence of mirai rows verified as gafgyt:")
for ev, c in Counter(r["evidence"] for r in qa if r["mb_family"] == "mirai" and r["verified_family"] == "gafgyt").most_common():
    p(f"    {c:3d}  {ev}")
mg = [r for r in qa if r["mb_family"] == "mirai" and r["verified_family"] == "gafgyt"]
p(f"    mirai->gafgyt rows whose gafgyt evidence is only the 5 generic words: "
  f"{sum(set(r['evidence'].split(';')) <= generic for r in mg)} of {len(mg)}")
gg = [r for r in qa if r["mb_family"] == "gafgyt" and r["verified_family"] == "gafgyt"]
p(f"    gafgyt->gafgyt rows whose evidence is only the 5 generic words: "
  f"{sum(set(r['evidence'].split(';')) <= generic for r in gg)} of {len(gg)}")

# drop-unclear cost: originals with agreement unclear go, and their twins with them
unclear = {r["sha256"] for r in qa if r["agreement"] == "unclear"}
twin_of = {r["unpacked_sha256"]: r["sha256"] for r in log if r["twin"] == "written"}


def dropped(r):
    return (r.sha256 in unclear) or (is_twin(r) and twin_of.get(r.sha256) in unclear)


keep = [r for r in mal if not dropped(r)]
p("\n## 'drop unclear' cost (originals with agreement unclear, plus their twins)")
p(f"  malicious rows kept {len(keep)} of {len(mal)}; originals kept {sum(not is_twin(r) for r in keep)} of "
  f"{sum(not is_twin(r) for r in mal)}; twins kept {sum(is_twin(r) for r in keep)} of {sum(is_twin(r) for r in mal)}")
ck = Counter((r.chip, r.family) for r in keep)
for chip in CHIPS:
    p(f"    {chip:8s} " + " ".join(f"{fam} {ck[(chip, fam)]:3d}" for fam in FAMS)
      + f" | total {sum(ck[(chip, f)] for f in FAMS):3d} (now {sum(1 for r in mal if r.chip == chip)})")
p(f"  by family kept: {dict(Counter(r.family for r in keep))}")
p(f"  packed originals kept: {dict(Counter(r.packed for r in keep if not is_twin(r) and r.packed != 'none'))}")

# ---- 7. split sizes with the repo's split builders (core rows, manifest order, seed 1337)
p("\n## split sizes (phylax.evaluation split builders, core-chip rows in manifest order, seed 1337)")
_, core_idx = evaluation._core_split(evaluation._arrays(rows)[1])
crow = [rows[i] for i in core_idx]
y, chips, groups, families, packed, linkage, collected, first_seen = evaluation._arrays(crow)
seed = 1337
p(f"  core rows {len(crow)}: benign {(y == 0).sum()}, malicious {(y == 1).sum()}, "
  f"benign packages {len(set(groups[y == 0]))}, malicious groups {len(set(groups[y == 1]))}")
p(f"  groups holding both labels: {len(set(groups[y == 0]) & set(groups[y == 1]))}")


def side(idx):
    idx = np.asarray(idx, dtype=int)
    return int((y[idx] == 0).sum()), int((y[idx] == 1).sum())


so = evaluation.static_only_folds(y, groups, linkage, seed)
te = np.concatenate([t for _, t in so])
p(f"  static-only: {len(so)} folds; test rows benign/malicious {side(te)}; each row tested once: {len(te) == len(set(te.tolist()))}")

hf = evaluation.held_out_family_folds(y, groups, families, seed)
fams_sorted = sorted(set(families[y == 1]) - {""})
for fam, (tr, tst) in zip(fams_sorted, hf):
    cand = int(((y == 1) & (families != fam)).sum())
    p(f"  held-out-family {fam:8s}: train benign/malicious {side(tr)}, test benign/malicious {side(tst)}, "
      f"other-family positives left out of training (share a group with {fam}): {cand - side(tr)[1]}")

tn = evaluation.train_old_test_new_folds(y, groups, families, first_seen, seed)
tr, tst = tn[0]
p(f"  train-old/test-new: train benign/malicious {side(tr)}, test benign/malicious {side(tst)}")
# per-family cut, same rule as train_old_test_new_folds (earliest first_seen per group, family of the
# group's first row, cut at the family's median over groups)
pos = np.flatnonzero(y == 1)
earliest, fam_of = {}, {}
for i in pos:
    g = groups[i]
    o = evaluation._ordinal(first_seen[i]) if first_seen[i] else None
    if o is not None and (g not in earliest or o < earliest[g]):
        earliest[g] = o
    if families[i] and g not in fam_of:
        fam_of[g] = families[i]
from datetime import date  # noqa: E402
tr_set, te_set = set(tr.tolist()), set(tst.tolist())
for fam in sorted(set(fam_of.values())):
    dated = sorted(g for g in fam_of if fam_of[g] == fam and g in earliest)
    med = float(np.median([earliest[g] for g in dated]))
    old = [i for i in pos if fam_of.get(groups[i]) == fam and earliest.get(groups[i], 1e18) <= med]
    newr = [i for i in pos if fam_of.get(groups[i]) == fam and earliest.get(groups[i], -1) > med]
    old_d = [earliest[groups[i]] for i in old]
    new_d = [earliest[groups[i]] for i in newr]
    p(f"    {fam:8s}: {len(dated)} dated groups, cut (median of group dates) {date.fromordinal(int(med))}"
      f"{' (+0.5 day)' if med % 1 else ''}; old rows {len(old)} "
      f"({date.fromordinal(min(old_d))}..{date.fromordinal(max(old_d))}), new rows {len(newr)} "
      f"({date.fromordinal(min(new_d))}..{date.fromordinal(max(new_d))}); "
      f"in fold train {sum(i in tr_set for i in old)}, in fold test {sum(i in te_set for i in newr)}")
p(f"  train-old/test-new test malware first_seen year: "
  f"{dict(Counter(first_seen[i][:4] for i in tst if y[i] == 1))}; train: {dict(Counter(first_seen[i][:4] for i in tr if y[i] == 1))}")

pu = evaluation.packed_unpacked_folds(y, groups, packed, seed)
tr, tst = pu[0]
p(f"  packed-vs-unpacked: train benign/malicious {side(tr)}, test benign/malicious {side(tst)}")
p(f"    packed benign in train {int(((y[tr] == 0) & (packed[tr] != 'none')).sum())}, in test {int(((y[tst] == 0) & (packed[tst] != 'none')).sum())}")
p(f"    test malware by packer {dict(Counter(packed[i] for i in tst if y[i] == 1))}; by family {dict(Counter(families[i] for i in tst if y[i] == 1))}")
fail_sha = {r["sha256"] for r in fails}
p(f"    test malware that are failed unpacks (scored on the UPX stub, no twin anywhere): "
  f"{sum(crow[i].sha256 in fail_sha for i in tst if y[i] == 1)}")
p(f"    train malware: twins {sum(is_twin(crow[i]) for i in tr if y[i] == 1)}, never packed {sum((not is_twin(crow[i])) for i in tr if y[i] == 1)}")

rl, y_shuf = evaluation.random_labels_folds(y, groups, seed)
te = np.concatenate([t for _, t in rl])
p(f"  random-labels: {len(rl)} folds; test rows {len(te)}; shuffled positives {int(y_shuf.sum())}")
p(f"  LOAO / ISA-family: every core row tested once: benign {(y == 0).sum()}, malicious {(y == 1).sum()}")
p(f"  ISA-family folds: {[sorted(set(chips[t].tolist())) for _, t in evaluation.leave_isa_family_out_folds(chips)]}")

OUT.write_text(buf.getvalue(), encoding="utf-8")
print(buf.getvalue())
