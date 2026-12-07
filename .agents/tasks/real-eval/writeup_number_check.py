"""Self-check for the write-up: list every number in reports/week4_results.md that does not
appear verbatim in one of its sources, so each one can be reviewed by hand. Read-only."""
from __future__ import annotations

import re
import sys
from pathlib import Path

RUN = Path(__file__).resolve().parent
ROOT = RUN.parents[2]
target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "reports" / "week4_results.md"
sources = [
    ROOT / "reports" / "eval.md",
    RUN / "verify_manifest.out.txt",
    RUN / "writeup_numbers.out.txt",
    RUN / "upx_strings_check.out.txt",
    RUN / "upx_banner_pairs.out.txt",
    RUN / "failed_unpack_insn.out.txt",
    RUN / "parity_truncated_30.md",
    RUN / "parity_truncated_30.csv",
    RUN / "features-log.md",
    RUN / "eval-log.md",
    RUN / "plan.md",
    RUN / "iter2_import.out.log",
    RUN / "parity.out.log",
    RUN / "task-real-eval" / "features" / "FEAT-002.json",
    RUN / "task-real-eval" / "features" / "FEAT-001.json",
    RUN / "task-real-eval" / "2026-12-07-131337-review.md",
    RUN / "task-real-eval" / "2026-12-07-063440-review.md",
    ROOT / "reports" / "week3_findings.md",
    ROOT / "samples" / "malicious" / "bazaar_elf" / "import_log.csv",
]
corpus = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sources)
text = target.read_text(encoding="utf-8")
# numbers: dates, decimals, percentages, integers (with optional thousands separators)
pat = re.compile(r"\d{4}-\d{2}-\d{2}|\d+(?:,\d{3})+|\d+(?:\.\d+)?%?")
seen, missing = set(), []
for m in pat.finditer(text):
    tok = m.group()
    if tok in seen:
        continue
    seen.add(tok)
    plain = tok.replace(",", "")
    if tok in corpus or plain in corpus:
        continue
    line = text.count("\n", 0, m.start()) + 1
    missing.append((line, tok))
print(f"{len(seen)} distinct numbers in {target.name}; {len(missing)} not found verbatim in the sources:")
for line, tok in missing:
    print(f"  line {line}: {tok}")
