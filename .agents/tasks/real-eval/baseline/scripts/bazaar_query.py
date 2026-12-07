"""Fetch MalwareBazaar METADATA (no malware) for IoT ELF candidates.

    $env:MB_AUTH_KEY = "<your key>"
    .venv\\Scripts\\python.exe scripts\\bazaar_query.py

Runs 5 small API queries (max 1,000 entries each): file type elf and the four
families. Saves raw JSON to data/bazaar/<query>.json and prints a
families x chips summary. The key is read from the environment only: it is never
written to disk or printed.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "bazaar"
API = "https://mb-api.abuse.ch/api/v1/"

QUERIES = [("get_file_type", "file_type", "elf")]
QUERIES += [("get_siginfo", "signature", s) for s in ("Mirai", "Gafgyt", "Mozi", "Tsunami")]
# the API returns each sample's chip in `file_arch`, so no chip-tag queries are needed.
# (get_taginfo tag queries were tried for a wider date range but MalwareBazaar returns
# errors/hangs on some tags; the family-stratified train-old/test-new split handles the
# date spread instead, so the extra queries are not worth the fragility.)


def query(key: str, kind: str, field: str, value: str) -> list[dict]:
    data = urllib.parse.urlencode({"query": kind, field: value, "limit": 1000}).encode()
    req = urllib.request.Request(API, data=data, headers={"Auth-Key": key, "User-Agent": "phylax-research"})
    for attempt in range(4):  # the API sometimes answers 502/503: wait and retry
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code < 500 or attempt == 3:
                raise
            time.sleep(10 * (attempt + 1))
    status = body.get("query_status")
    if status not in ("ok",):
        print(f"  {kind} {value}: {status}")
        return []
    return body.get("data") or []


def main() -> int:
    key = os.environ.get("MB_AUTH_KEY", "").strip().strip("<>\"' ")
    if not key:
        sys.exit('set your key first:  $env:MB_AUTH_KEY = "<your key>"')
    OUT.mkdir(parents=True, exist_ok=True)
    seen: dict[str, dict] = {}
    for kind, field, value in QUERIES:
        saved = OUT / f"{kind}__{value}.json"
        if saved.exists():  # already fetched on an earlier run
            rows = json.loads(saved.read_text(encoding="utf-8"))
            for r in rows:
                if (r.get("file_type") or "").lower() == "elf":
                    seen.setdefault(r["sha256_hash"], r)
            print(f"{kind:14s} {value:10s} {len(rows):5d} entries (saved earlier)")
            continue
        try:
            rows = query(key, kind, field, value)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                sys.exit("key rejected (HTTP %d): check MB_AUTH_KEY is exactly your Auth-Key, "
                         "no < > or spaces, and that it is active on auth.abuse.ch" % e.code)
            raise
        (OUT / f"{kind}__{value}.json").write_text(json.dumps(rows), encoding="utf-8")
        elf = [r for r in rows if (r.get("file_type") or "").lower() == "elf"]
        for r in elf:
            seen.setdefault(r["sha256_hash"], r)
        print(f"{kind:14s} {value:10s} {len(rows):5d} entries, {len(elf):5d} ELF")
        time.sleep(1.5)  # be polite to the API

    fam = Counter()
    for r in seen.values():
        fam[((r.get("signature") or "unknown"), r.get("file_arch") or "?")] += 1
    chips = sorted({c for _, c in fam})
    fams = [f for f, _ in Counter(f for f, _ in fam.elements()).most_common(8)]
    print(f"\n{len(seen)} unique ELF candidates (metadata only). Family x chip hint:")
    print("family".ljust(14) + "".join(c.rjust(9) for c in chips))
    for f in fams:
        print(f[:13].ljust(14) + "".join(str(fam[(f, c)]).rjust(9) for c in chips))
    print(f"\nsaved to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
