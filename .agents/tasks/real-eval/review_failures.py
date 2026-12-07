"""Reviewer helper: the root error of each failure in feat002_full_after_import.log (read-only)."""
import re
from pathlib import Path

RUN = Path(r"d:\Endeavors\Coding\Projects\Phylax\.agents\tasks\real-eval")
text = (RUN / "feat002_full_after_import.log").read_text(encoding="utf-8", errors="replace")
out = []
for block in re.split(r"\n_{5,} (test_\S+) _{5,}\n", text)[1:]:
    out.append(block[:120] if block.startswith("test_") else "")
names = re.findall(r"\n_{5,} (test_\S+) _{5,}\n", text)
bodies = re.split(r"\n_{5,} test_\S+ _{5,}\n", text)[1:]
for name, body in zip(names, bodies):
    errs = [ln.strip() for ln in body.splitlines() if ln.startswith("E ")]
    out.append(f"{name}: {errs[-1][:160] if errs else '(no E line)'}")
(RUN / "review_failures.txt").write_text("\n".join(x for x in out if x) + "\n", encoding="utf-8")
