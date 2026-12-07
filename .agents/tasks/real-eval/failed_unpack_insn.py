import csv, numpy as np
from pathlib import Path
log = list(csv.DictReader(open("samples/malicious/bazaar_elf/import_log.csv", newline="", encoding="utf-8")))
for r in sorted((r for r in log if r["unpack"].startswith("failed")), key=lambda r: (r["mb_family"], r["chip"], r["sha256"])):
    z = np.load(Path(".cache/features/v8") / (r["sha256"] + ".npz"))
    print(r["sha256"][:16], r["mb_family"], r["chip"], r["packed"], "n_insn=%d" % int(z["stats"][0]))
