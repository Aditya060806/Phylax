# FEAT-002 parity: the 30 truncated malware files (decision A)

**Result: parity passed, with 30 explained differences.** The orchestrator accepted the bytes-based
parse (decision A, 2026-12-07) after the parity proof stopped on them.

- Benign: all 486 fingerprints are equal. All 486 feature files re-extracted with the new parse
  are array-identical to `.cache/features/v8`, and all 486 cache hashes are unchanged
  (`parity_report.json`).
- Malware: 490 of 520 distinct files have equal fingerprints. No file fails to parse with
  either method.
- The 30 differing files differ in one field only: the `physical_size` of the executable PT_LOAD.
  Each of these files is shorter than its program header claims (`p_filesz` runs past the end of
  the file). The old `lief.ELF.parse(list(raw))` reports the header's `p_filesz`. The new
  `parse_elf(raw)` reports the bytes the file actually holds. Each method gave the same answer in
  3 repeats, so the input form causes the difference (`parity_diff_probe.json`).
- Effect on features (`parity_feat30_probe.json`): the code bytes read are identical for all 30
  and the raw-bytes baseline is identical. 22 files change only their lift statistics. 8 files
  change their P-code features: with the header size the lifter read nothing (0 instructions);
  with the bytes size it lifts the 1 to 362 instructions present.

## How they are handled
- They stay in the corpus. Every malware feature is built with the new parse only; no list-parsed
  value is ever used. No malware features existed when the parse changed (`.cache/features/v8`
  holds only the 486 benign files). The list-parsed scratch cache `parity-feat30-old/` in this
  folder is evidence only and must never be copied into `.cache/`.
- The full table is `parity_truncated_30.csv` (written by `parity_truncated_30.py` after the
  regenerated import). Columns: sha256, MalwareBazaar family, chip, packer, unpack outcome, file
  size, header `p_filesz`, bytes present, instructions lifted under each parse, group, path.

## Facts for the write-up (`reports/week4_results.md`, limitations)
- 30 of the 516 malicious rows are truncated: 20 Mozi, 6 Gafgyt and 4 Mirai, all originals (no
  twin), on arm (6), mips (10) and mipsel (14). The bytes present are 1.1% to 95% of the size the
  header claims. Features come from the bytes present; nothing beyond the end of the file is read.
- Overlap with failed unpacks: the regenerated import has **20** failed unpacks. The brief's 24 is
  a miscount: plan decision 4 shows it as 76 - 52. **16 of the 30** truncated files are failed
  unpacks: 14 Mozi and 2 Mirai, all upx-tampered stubs whose PackHeader is gone (upx: "CantUnpackException:
  header corrupted 1"). They are scored on the UPX stub alone. 9 of these 16 lift no instruction
  under either parse, so they carry no P-code evidence. The other 7 lift 1 to 86 instructions.
- The 4 failed unpacks that are not truncated: 3 Gafgyt (aarch64 x2, x86_64) with intact UPX
  headers that upx refuses ("NotPackedException: not packed by UPX") and 1 Mozi (mips).
- The other 14 truncated files are not packed: 6 Gafgyt mipsel, 6 Mozi arm and 2 Mirai mipsel.
  They lift 6 to 132,011 instructions from the bytes present.
- Mozi is the most affected family: 20 of 22 Mozi files are truncated, 15 of 22 failed to unpack,
  and 8 of the 20 truncated Mozi files lift no instruction.
