import re
from pathlib import Path
from phylax import dataset
ID = re.compile(rb"\$Id: UPX (\d+\.\d+)")
BANNER = b"This file is packed with the UPX executable packer"
from collections import Counter
c = Counter()
for r in dataset.read_manifest("data/manifest.csv"):
    if r.packed == "none":
        continue
    d = Path(r.path).read_bytes()
    c[(r.label, r.packed, bool(ID.search(d)), BANNER in d)] += 1
for k, v in sorted(c.items()):
    print(k, v)
