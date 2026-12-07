# PHYLAX

*Malware speaks many chip languages. PHYLAX reads them all.*

A static, cross-architecture IoT malware detector for **PS-5** (AI/ML for Security).
It translates ELF binaries from any supported chip into Ghidra P-code and extracts
chip-neutral evidence:

- **syscall profile**: each chip's numbering is mapped to one shared name table
- **normalised P-code n-grams**
- **strings and constants**, with arch-revealing words filtered out
- **code shape**

It is evaluated with leave-one-architecture-out (LOAO) tests against a raw-bytes
baseline.

**Safety: no sample is ever executed.** Files are only read as bytes. Every scanned
file is copied read-only to `quarantine/<sha256>.bin.locked`, and a test fails if
the package imports anything that could run a process.

## Setup (Windows, PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
powershell -ExecutionPolicy Bypass -File scripts\build_benign.ps1   # benign test builds for 6 chips
.\.venv\Scripts\python.exe -m pytest -q
```

## Build the dataset
```powershell
.\.venv\Scripts\python.exe -I scripts\fetch_openwrt.py          # ~50 MB benign corpus, SHA256-checked
.\.venv\Scripts\python.exe -I scripts\fetch_debian_static.py    # ~20 MB static programs (busybox, sash, zsh, mksh)
.\.venv\Scripts\python.exe scripts\build_static_tools.py          # darkhttpd, microsocks, lua, sqlite for 7 chips (~20 min)
.\.venv\Scripts\phylax.exe manifest add samples\benign\openwrt --label benign --source openwrt-23.05.5
.\.venv\Scripts\phylax.exe manifest add samples\benign\debian --label benign --source debian-static
.\.venv\Scripts\phylax.exe manifest add samples\benign\selfbuilt --label benign --source zig-musl-opensource
.\.venv\Scripts\phylax.exe manifest refresh                      # packer column for older rows
.\.venv\Scripts\phylax.exe build                                 # cached features (~15 min first time)
.\.venv\Scripts\phylax.exe stats
.\.venv\Scripts\python.exe scripts\corpus_report.py               # lifting quality + chip and linkage probes
```

UPX (for unpacking, and for packed clean examples): put the official `upx.exe` in `tools\upx\`, then
```powershell
.\.venv\Scripts\python.exe scripts\pack_benign.py                 # 77 packed clean programs + round-trip report
.\.venv\Scripts\phylax.exe manifest add samples\benign\upx --label benign --source upx-selfpacked
```

### Malware (MalwareBazaar)
Use the offline lab machine, or a folder excluded from antivirus. Every step except the
download works without the key; the key comes from your own terminal only.
```powershell
$env:MB_AUTH_KEY = "<your key>"
.\.venv\Scripts\python.exe scripts\bazaar_query.py                # metadata only: ~2,400 IoT ELF candidates
.\.venv\Scripts\python.exe -I scripts\select_bazaar.py            # choose ~480: balanced, near-duplicates removed
.\.venv\Scripts\python.exe -I scripts\fetch_bazaar.py --dry-run   # show the plan
.\.venv\Scripts\python.exe -I scripts\fetch_bazaar.py --approval-ref "<who approved, when>"   # zips, locked
.\.venv\Scripts\python.exe -I scripts\import_bazaar.py            # ELF out of the zips, groups, UPX twins, manifest
.\.venv\Scripts\phylax.exe build
.\.venv\Scripts\phylax.exe eval                                   # reports\eval.md
```
- **Selection** (`select_bazaar.py`): family from MalwareBazaar's signature, one sample per
  near-duplicate cluster (TLSH ≤ 30), equal family shares per chip, spread over first-seen
  dates. 60 per training chip; 25 each for SH4, m68k and SPARC, which are only ever tested.
- **Import** (`import_bazaar.py`): chip from the ELF header; programs only (static-PIE included;
  relocatable objects, shared libraries and 64-bit PPC64/SPARC V9 are excluded and logged);
  near-copies (TLSH ≤ 50 on unpacked content, across families) share one group, which every
  train/test split respects; UPX samples get an unpacked twin in the same group (failures are
  logged with upx's message). Re-running replaces the MalwareBazaar rows and leaves the rest
  untouched. Rows carry family, `first_seen`, the download date as `collected` and the approval
  reference; `import_log.csv` and `label_qa.csv` record every decision.

## Use
```powershell
.\.venv\Scripts\phylax.exe scan samples\benign_bin\syscall_probe-ppc.elf
.\.venv\Scripts\phylax.exe rosetta djb2_hash --archs arm mips x86
.\.venv\Scripts\phylax.exe gate
```

## Status
| Week | Piece | State |
|------|-------|-------|
| 1 | ingest, lift, syscall recovery, features, Rosetta, gate | done; see `reports/week1_gate.md` |
| 2 | manifest + cached features, OpenWrt benign corpus (322 programs, 7 chips), MIPS16/Thumb, chip-blindness probe | done; see `reports/week2_findings.md` |
| 3 | static benign corpus (385 programs), linkage probe, mode-switch fix, code-free strings | done; see `reports/week3_findings.md` |
| 3+ | manifest fields (family, packed, endian, collected, approval_ref), UPX detection + header repair, instruction-mode check | done; see `reports/week3_findings.md` |
| 4–5 | LightGBM + calibration, evaluation harness (9 tests), malware pipeline (query → select → fetch → import), clean-corpus rework | done; first real results (516 MalwareBazaar rows, 486 clean programs) in `reports/week4_results.md`; week 5 re-run with 605 clean programs (117 new static, UPX twins matching the malware's packing recipes) and reasons that quote strings in `reports/week5_results.md`; full numbers in `reports/eval.md` |
| 6–7 | FastAPI + web UI (Scan, Rosetta, Proof, Safety) | |
| 8 | Pico verdict light (USB serial), demo rehearsal | |

## Layout
- `phylax/archs.py`: everything chip-specific (lifter language, syscall register and instruction)
- `phylax/ingest.py`: hashing, ELF parsing, read-only quarantine
- `phylax/packing.py`: UPX detection (including tampered headers) and in-memory header repair. Unpacking
  itself is `scripts/unpack_upx.py` (`upx -d`, outside the package; nothing is executed)
- `phylax/lift.py`: P-code lifting with per-window instruction mode (MIPS16, Thumb), mode-switch
  neutralisation, data-window filtering, token normalisation, constant propagation for syscalls
- `phylax/features/`: syscalls, P-code n-grams, strings, shape, raw-bytes baseline
- `phylax/rosetta.py`: same function across chips (demo + gate)
- `phylax/data/syscalls.json`: per-ABI syscall tables (sh4, m68k and sparc32 cross-checked against the
  kernel `syscall.tbl`, torvalds/linux v6.12, and corrected; see `.agents/tasks/exotic-clean/summary.md`)
