"""Write task-real-eval/verdict.json from the finished review document (reviewer helper)."""
import json
from pathlib import Path

ROOT = Path(r"d:\Endeavors\Coding\Projects\Phylax")
TASK = ROOT / ".agents" / "tasks" / "real-eval" / "task-real-eval"
DOC = TASK / "2026-12-07-063440-review.md"

summary = (
    "I reviewed every changed file under phylax/, scripts/, tests/, README.md and pyproject.toml against "
    "baseline/: 11 files changed, 2 test files are new, and pyproject.toml is unchanged (the earlier pyzipper "
    "dev-extra edit is correct). I also reviewed the FEAT-001/FEAT-002 evidence. As far as I could verify, the "
    "code and the data are correct. My own full pytest run, with nothing else active, gave 82 passed. The "
    "no-exec gate finds no banned text under phylax/. phylax/features/, lift.py and FEATURE_VERSION v8 are "
    "identical to the baseline. The benign rows are byte-identical to data/manifest.pre-malware.bak.csv. All 516 "
    "malicious rows carry the exact approval wording 'self-sourced from MalwareBazaar, approved by Aditya Pandey, "
    "2026-12-06', collected 2026-12-06, an mb-gNNN package and a file whose SHA256 matches. The 486 benign .npz "
    "hashes are unchanged. The static-PIE rule changes the class of none of the 516 benign ELF files. The import "
    "ran twice with identical output using the current code (last code edit 04:02, import 05:16), and "
    "verify_manifest.py passes. The parity proof shows 486/486 benign feature files identical; 30 truncated "
    "malware files differ, which decision A accepted. Both manifest backups and bazaar_elf.first-import.bak are "
    "kept, and nothing was run except upx -d from scripts/. I am requesting changes for four reasons. First, the "
    "user's rule 'tests covering every code change' is not met for the import's fail-closed guards: the stop when "
    "parsing raises, the provenance/approval check, the SHA256-collision stop, the changed-file stop, the content "
    "exclusions and the twin drops. Second, T1 does not prove that pruning uses training benign only, and no test "
    "checks that the raw baseline stays unpruned. Third, the T7 and parse_elf docstrings claim the list and bytes "
    "parses are equivalent, which the 30 truncated files contradict, and no test pins that behaviour. Fourth, the "
    "stdout summary prints the all-core pruner's column count next to the LOAO headline, and this must be fixed "
    "before the single eval run. A probe showed that the untested guards work today, so the fixes are tests, "
    "docstrings and one summary line, and none of them changes the data already produced. If anything the import "
    "runs (scripts/import_bazaar.py, or phylax/ingest.py, dataset.py, neardup.py, family_sig.py or packing.py) "
    "changes beyond docstrings, re-run the import twice and then verify_manifest.py. Review document: " + str(DOC)
)

findings = [
    {
        "file": str(ROOT / "tests" / "test_import_bazaar.py"),
        "problem": (
            "The import's fail-closed guards have no tests: the stop when parse_elf raises "
            "(scripts/import_bazaar.py L249-251 and L271-273, the answer to the brief's 'bad cast' crash); the "
            "provenance check that keeps rows without the approval wording out (L224-229); the SHA256-collision "
            "stop that protects the benign rows (L325); the stop when a locked file's bytes have changed (L331); "
            "the exclusions for a hash mismatch, a file that is not an ELF, a 2-member ZIP and an unreadable ZIP "
            "(L160-172, L242-245); a dropped twin (L282); and a twin identical to an earlier twin (L293). A "
            "reviewer probe (.agents/tasks/real-eval/review_guard_probe.py and .log) shows they work today, but "
            "nothing protects them from regressions, and the user's rule asks for tests covering every code change."
        ),
        "fix": (
            "Add tests inside scripts/scratch.project_scratch(), with benign or synthetic files only. Reuse "
            "_provenance and _log, and use the probe as a template. (1) Monkeypatch import_bazaar.parse_elf to "
            "raise RuntimeError('bad cast'), once for an original and once for a twin only: each gives SystemExit, "
            "no out dir and an unchanged manifest. (2) An empty approval_ref, and separately a malformed "
            "downloaded_at: SystemExit with nothing written. (3) A sample whose sha256 is already a benign row of the "
            "manifest: SystemExit, with the manifest bytes unchanged. (4) After a good run, flip one byte of an "
            "expected locked file: SystemExit, with the manifest unchanged. (5) A hash mismatch, non-ELF content, a "
            "2-member ZIP and a wrong-password ZIP: status excluded, with the reasons 'hash mismatch', 'not an "
            "ELF', 'zip has 2 files (expected 1)' and 'unreadable zip: RuntimeError'. (6) Monkeypatch "
            "import_bazaar.unpack_with_status to return another chip's ELF for one sample (twin 'dropped: chip "
            "...') and the same bytes for two samples ('identical to twin of ...'). These are tests only: do not "
            "change scripts/import_bazaar.py unless a test exposes a bug, and if one does, re-run the import twice "
            "and then verify_manifest.py."
        ),
    },
    {
        "file": str(ROOT / "tests" / "test_evaluation.py"),
        "problem": (
            "T1 (test_fold_pruning_never_sees_test_rows) records only the chip set passed to "
            "ChipLeakPruner.fit. Its synthetic positives cover every chip, so a pruner fitted on all training rows, "
            "malware included, would also pass, and the test does not prove 'fitted on the fold's training benign "
            "only'. No test checks that the raw-bytes baseline is never pruned: T5 would still pass if _run passed "
            "prune=True for Xr_all."
        ),
        "fix": (
            "In SpyPruner.fit, also record X.shape. In T1, assert that each fit's row count equals "
            "len(tr[y[tr] == 0]) for its fold. Add a REAL-mode check, either by extending T5 or as a new test that "
            "monkeypatches evaluation.ChipLeakPruner with the same spy. It should assert that every recorded fit "
            "has X.shape[1] == len(evaluation._cols_for(TINY, evaluation.LEAD)), so no fit ever sees the "
            "raw-bytes matrix."
        ),
    },
    {
        "file": str(ROOT / "tests" / "test_dataset.py"),
        "problem": (
            "T7's docstring says that parsing from bytes 'gives exactly what the old list(raw) form gave', and the "
            "parse_elf docstring in phylax/ingest.py does not mention any difference. parity_report.json shows 30 "
            "truncated malware files (20 of the 22 Mozi) where the bytes form reports the executable PT_LOAD's "
            "physical_size as the bytes present and the list form reports p_filesz; 8 of them lift 0 instructions "
            "under the list form and 1-362 under the bytes form. No test pins the bytes-form behaviour that those "
            "30 rows' features depend on, and the cache key (FEATURE_VERSION) would not catch a LIEF change."
        ),
        "fix": (
            "Change T7's docstring so the claim is limited to complete files. Add a test that cuts 100 bytes from "
            "conftest.synthetic_elf64(2, 0x401000) and asserts that parse_elf reports the PT_LOAD's physical_size "
            "as len(raw), i.e. 1044, where the list form gives 1144 "
            "(.agents/tasks/real-eval/review_trunc_probe.log). Add one sentence to the parse_elf docstring in "
            "phylax/ingest.py: on a file shorter than a segment's p_filesz, the bytes form reports the bytes "
            "present. This is a docstring change only, with no behaviour change. Keep the no-exec gate clean "
            "(write 'the `phylax eval` command', with no parenthesis)."
        ),
    },
    {
        "file": str(ROOT / "phylax" / "evaluation.py"),
        "problem": (
            "_summary (L887-897) prints 'chip-leak columns dropped: {n_dropped}' directly above the LOAO headline. "
            "n_dropped is the count of the pruner fitted on all core-chip benign, which the LOAO folds no longer "
            "use; the per-fold counts appear only in the report's model card. The `phylax eval` command runs only "
            "once, so the stdout summary can only be corrected before that run."
        ),
        "fix": (
            "Label the count as the all-core pruner's (used for never-seen, chip-blindness and examples) and say "
            "that the fold tests prune per fold. Alternatively, pass fold_dropped to _summary and print the "
            "per-fold min-max range. Extend T5 to assert the new summary wording, and keep the no-exec gate clean."
        ),
    },
]

out = {"verdict": "CHANGES_REQUESTED", "summary": summary, "findings": findings, "reviewDoc": str(DOC)}
(TASK / "verdict.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
check = json.loads((TASK / "verdict.json").read_text(encoding="utf-8"))
print(check["verdict"], len(check["findings"]), sorted(check))
