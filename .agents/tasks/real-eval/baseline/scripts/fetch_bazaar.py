"""Download chosen MalwareBazaar samples, still zipped and locked.

    python -I scripts/select_bazaar.py                     # choose offline (no key, no malware)
    python -I scripts/fetch_bazaar.py --wanted data/bazaar/wanted.csv --dry-run
    python -I scripts/fetch_bazaar.py --wanted data/bazaar/wanted.csv --approval-ref "<basis>"

WHAT IT NEVER DOES
  It never extracts or executes a sample. Each file is saved as the ZIP that
  MalwareBazaar serves (password "infected"), read-only, under
  samples/malicious/bazaar/<family>/<sha256>.zip. scripts/import_bazaar.py reads
  the ELF straight out of the ZIP later; nothing in PHYLAX ever starts a process.

BEFORE YOU RUN IT
  * Use the offline lab machine, or at least a folder excluded from antivirus:
    Defender deletes these on sight, which breaks the provenance log.
  * --approval-ref records the basis for using these samples (organiser approval
    reference, or who approved the source and when). Every manifest row keeps it.
  * The Auth-Key comes from the environment only, never the command line:
        $env:MB_AUTH_KEY = "....."
  * Re-running is safe: samples already downloaded are skipped.

API: POST https://mb-api.abuse.ch/api/v1/ with an Auth-Key header;
query=get_file returns the password ZIP for one sha256.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API_URL = "https://mb-api.abuse.ch/api/v1/"
UA = "phylax-corpus-fetcher/0.2 (defensive malware-detector research)"
FAMILIES = ["mirai", "gafgyt", "mozi", "tsunami"]
PROV_FIELDS = ["sha256", "chip_hint", "family", "signature", "first_seen", "file_name", "file_size",
               "tlsh", "role", "source", "approval_ref", "downloaded_at", "zip_path", "status"]


def auth_key() -> str:
    for var in ("MB_AUTH_KEY", "ABUSE_CH_KEY", "MALWAREBAZAAR_AUTH_KEY"):
        key = os.environ.get(var, "").strip().strip("<>\"' ")
        if key:
            return key
    sys.exit('No Auth-Key. In PowerShell:  $env:MB_AUTH_KEY = "your-key"   then re-run.')


def post(data: dict, key: str, timeout: int = 120, retries: int = 5) -> bytes:
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(API_URL, data=body, headers={"Auth-Key": key, "User-Agent": UA})
    for i in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                sys.exit(f"Key rejected (HTTP {e.code}): check MB_AUTH_KEY (no < > or spaces).")
            if i == retries - 1:
                raise
        except (urllib.error.URLError, TimeoutError):
            if i == retries - 1:
                raise
        wait = 5 * (i + 1)
        print(f"    server busy; retrying in {wait}s")
        time.sleep(wait)
    raise RuntimeError("unreachable")


def read_wanted(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def already_have(out: Path, prov: Path) -> set[str]:
    have = {p.stem for p in out.rglob("*.zip")}
    if prov.exists():
        with prov.open(newline="", encoding="utf-8") as f:
            have |= {r["sha256"] for r in csv.DictReader(f) if r.get("status") == "ok"}
    return have


def download(sha: str, family: str, key: str, out: Path) -> tuple[bool, str]:
    blob = post({"query": "get_file", "sha256_hash": sha}, key)
    if blob[:2] != b"PK":  # an error JSON (file_not_found, ...) instead of a ZIP
        try:
            return False, json.loads(blob.decode("utf-8", "replace")).get("query_status", "unknown")
        except Exception:
            return False, "non-zip response"
    dst = out / family / f"{sha}.zip"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(blob)
    os.chmod(dst, stat.S_IREAD)
    return True, str(dst.relative_to(ROOT)).replace("\\", "/")


def log(prov: Path, w: dict, zip_path: str, status: str, approval_ref: str) -> None:
    new = not prov.exists()
    with prov.open("a", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=PROV_FIELDS)
        if new:
            wr.writeheader()
        wr.writerow({**{k: w.get(k, "") for k in PROV_FIELDS}, "source": "malwarebazaar",
                     "approval_ref": approval_ref, "zip_path": zip_path, "status": status,
                     "downloaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--wanted", default="data/bazaar/wanted.csv")
    ap.add_argument("--out", default="samples/malicious/bazaar")
    ap.add_argument("--approval-ref", default="")
    ap.add_argument("--sleep", type=float, default=1.0, help="seconds between downloads (be polite)")
    ap.add_argument("--dry-run", action="store_true", help="show the plan; download nothing")
    args = ap.parse_args()

    wanted_path = Path(args.wanted) if Path(args.wanted).is_absolute() else ROOT / args.wanted
    if not wanted_path.exists():
        sys.exit(f"{args.wanted} not found: run  python -I scripts/select_bazaar.py  first")
    out = ROOT / args.out
    prov = out / "provenance.csv"
    wanted = read_wanted(wanted_path)
    have = already_have(out, prov)
    todo = [w for w in wanted if w["sha256"] not in have]

    t = Counter((w["chip_hint"], w["family"]) for w in todo)
    chips = sorted({c for c, _ in t})
    print(f"{len(wanted)} samples in {args.wanted}; {len(wanted) - len(todo)} already downloaded; {len(todo)} to fetch")
    print("  chip      " + "".join(f"{f:>9}" for f in FAMILIES))
    for c in chips:
        print(f"  {c:8s}  " + "".join(f"{t[(c, f)]:>9}" for f in FAMILIES))
    mb = sum(int(w.get("file_size") or 0) for w in todo) / 1e6
    print(f"  about {mb:.0f} MB before compression")
    if args.dry_run:
        print("--dry-run: nothing downloaded.")
        return 0
    if not args.approval_ref.strip():
        sys.exit('--approval-ref is required for a real download (who approved this source, and when).')

    key = auth_key()
    out.mkdir(parents=True, exist_ok=True)
    ok = failed = 0
    for i, w in enumerate(todo, 1):
        try:
            success, info = download(w["sha256"], w["family"], key, out)
        except Exception as e:  # keep going; the failure is logged and a re-run retries it
            success, info = False, f"{type(e).__name__}"
        log(prov, w, info if success else "", "ok" if success else f"failed: {info}", args.approval_ref.strip())
        ok += success
        failed += not success
        if i % 10 == 0 or i == len(todo):
            print(f"  {i}/{len(todo)}  ok={ok} failed={failed}")
        time.sleep(args.sleep)
    print(f"\nDone: {ok} ZIPs under {args.out}, {failed} failed (re-run to retry). Log: {prov.relative_to(ROOT)}")
    print("Next:  python -I scripts/import_bazaar.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
