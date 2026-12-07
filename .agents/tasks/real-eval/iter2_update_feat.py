import json
from pathlib import Path
d = Path(r"d:\Endeavors\Coding\Projects\Phylax\.agents\tasks\real-eval\task-real-eval\features")
common = (" Verification (iteration 2, from the repo root, one heavy process at a time): targeted "
  "`pytest tests\\test_import_bazaar.py tests\\test_dataset.py tests\\test_evaluation.py -q` -> 39 passed, 2 sklearn warnings; "
  "full suite `.venv\\Scripts\\python.exe -m pytest -q` -> 92 passed, 2 sklearn warnings, 201 s (log RUN\\iter2_full.log), "
  "which includes the no-exec gate test_package_never_executes_anything. Not run: phylax build, the `phylax eval` command.")
f1 = ("\n\nITERATION 2 (verdict CHANGES_REQUESTED, findings 2 and 4 are FEAT-001's). "
  "Finding 2: tests/test_evaluation.py gets _spy_pruner(fits), a ChipLeakPruner subclass recording (chip set, X.shape) per fit. "
  "T1 now also asserts that each fold's fit has shape (len(tr[y[tr]==0]), lead width) and that the fold's training set holds malware "
  "kept out of the fit, so a pruner fitted on all training rows fails. T5 (REAL mode) monkeypatches evaluation.ChipLeakPruner with the spy "
  "and asserts that every fit (all-core pruner + per-fold pruners) has X.shape[1] == len(_cols_for(TINY, LEAD)) = 54, never the raw width (4), "
  "so the raw-bytes baseline is never pruned. Finding 4: phylax/evaluation.py _summary(..., fold_dropped=None) now prints "
  "'chip-leak columns dropped: <min> to <max> per fold in the fold tests (LOAO included), pruned on each fold's training benign; "
  "<n> by the pruner fitted on all core-chip benign (never-seen, chip-blindness, examples)'; run_harness passes fold_dropped. "
  "Only that console line changes (it relabels a count that was misattributed); the report text is unchanged. T5 asserts the new wording. "
  "Files changed: phylax/evaluation.py, tests/test_evaluation.py. No banned text added under phylax/." + common)
f2 = ("\n\nITERATION 2 (verdict CHANGES_REQUESTED, findings 1 and 3 are FEAT-002's). "
  "Finding 1: tests/test_import_bazaar.py gets helpers _zip, _set_provenance, _argv, _benign_row, _stops and 9 new test cases, all in "
  "project_scratch() on benign/synthetic files: test_parse_raising_stops_the_import (import_bazaar.parse_elf monkeypatched to raise "
  "RuntimeError('bad cast') for the original, then only for the twin via a monkeypatched unpack_with_status: SystemExit, no out dir, manifest bytes unchanged); "
  "test_incomplete_provenance_stops_the_import (4 params: empty and blank approval_ref, malformed and empty downloaded_at: SystemExit, nothing written); "
  "test_sha256_already_a_benign_row_stops_the_import ('1 SHA256 collision(s)', manifest unchanged); test_changed_locked_file_stops_the_import "
  "('0 stray and 1 changed file(s)', manifest unchanged); test_content_problems_are_excluded_with_their_reason (exact reasons 'hash mismatch', "
  "'not an ELF', 'zip has 2 files (expected 1)', 'unreadable zip: RuntimeError'; good sample imported, only it in the manifest); "
  "test_dropped_and_duplicate_twins_are_logged ('dropped: chip arm, original x86_64'; 'written' and 'identical to twin of <sha>'; one __unpacked file, 4 rows). "
  "No test exposed a bug; scripts/import_bazaar.py unchanged. Finding 3: T7 docstring limited to complete files; new "
  "test_parse_elf_truncated_segment_size_is_bytes_present (synthetic_elf64(2, 0x401000) is 1144 bytes; cut 100 -> parse_elf PT_LOAD physical_size == 1044 == len(raw)); "
  "phylax/ingest.py parse_elf docstring gains one sentence on the truncated-file difference (docstring only, parse path unchanged, so the parity proof was not re-run). "
  "Because ingest.py was touched, the import was re-run per plan item 12 (alone): snapshot of manifest/label_qa/import_log in RUN\\iter2_pre_import\\, "
  "`.venv\\Scripts\\python.exe -I -u scripts\\import_bazaar.py` exit 0 (RUN\\iter2_import.out.log; 479 read, 464 imported, 15 excluded); "
  "manifest.csv, label_qa.csv and import_log.csv SHA256 identical before and after; 518 files under bazaar_elf, no *.bin.locked rewritten (only the two CSVs got new mtimes, same bytes). "
  "Outputs did not change, so no bazaar_elf rename was needed. verify_manifest.py exit 0, every check [ok] (486 benign rows identical to the pre-malware backup; "
  "516 malicious rows = 464 + 52 twins; 479 log rows; 20 failed unpacks with upx's message; log RUN\\iter2_verify.log). 479 ZIPs present; both manifest backups and "
  "bazaar_elf.first-import.bak kept. Files changed: phylax/ingest.py (docstring), tests/test_dataset.py, tests/test_import_bazaar.py." + common)
for name, extra in (("FEAT-001.json", f1), ("FEAT-002.json", f2)):
    p = d / name
    j = json.loads(p.read_text(encoding="utf-8-sig"))
    j["findings"] = j["findings"] + extra
    p.write_text(json.dumps(j, indent=4), encoding="utf-8")
print("ok")
