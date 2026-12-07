# UPX separability check: packed clean vs packed malware

Written by `scripts/upx_parity_check.py` (read-only). 79 packed clean rows and 79 packed malware rows of `data/manifest.csv`; fields from `scripts/upx_recipe.py`.

**Result: PASS**

| check | result | detail |
|---|---|---|
| per chip, clean recipe multiset is contained in the malware recipe multiset | pass | equal on every chip |
| no field value is on packed clean files only | pass | none |
| no UPX stub token is on packed clean files only | pass | none |
| no packed clean file carries "5.31", "1996-2026" or "$Id: UPX 5.31" | pass | absent from all 79 |
| depth-3 tree, chip held out: AUROC <= 0.60 | pass | AUROC 0.500 on held-out chips (trained on all rows and scored on them: 0.513) |

## Rows per chip

| chip | packed clean | packed malware | held-out AUROC |
|---|---|---|---|
| aarch64 | 7 | 7 | 0.500 |
| arm | 12 | 12 | 0.500 |
| mips | 15 | 15 | 0.500 |
| mipsel | 15 | 15 | 0.500 |
| ppc | 9 | 9 | 0.500 |
| x86 | 9 | 9 | 0.500 |
| x86_64 | 12 | 12 | 0.500 |

## Field values (clean / malware)

- `id_version`: 3.91 1/1, 3.94 12/12, 3.95 2/2, 3.96 3/3, 4.22 14/14, 4.24 5/5, 5.02 8/8, none 34/34
- `banner`: False 34/34, True 45/45
- `info_prefix`: False 32/32, True 47/47
- `lver`: 13 52/52, 14 27/27
- `lfmt`: 12 9/9, 132 9/9, 137 15/15, 22 12/12, 23 12/12, 30 15/15, 42 7/7
- `ph_present`: False 17/17, True 62/62
- `ph_method`: 14 39/39, 2 13/13, 3 1/1, 8 5/5, 9 4/4, none 17/17
- `ph_level`: 10 39/39, 7 4/4, 8 14/14, 9 5/5, none 17/17
- `magic`: 0a000000 14/14, 55505821 62/62, 59545399 2/2, f596a4b5 1/1
- `p_info_zeroed`: False 62/62, True 17/17
- `years`: 1996-2013 1/1, 1996-2017 12/12, 1996-2018 2/2, 1996-2020 3/3, 1996-2024 19/19, 1996-2025 8/8, none 34/34
- `upx_count`: 0 5/5, 1 28/28, 3 39/38, 4 7/8
- `prot_exec_text` (loader text, reported only): False 25/52, True 54/27
- `proc_self_exe_text` (loader text, reported only): False 29/49, True 50/30
- `memfd_text` (loader text, reported only): False 77/77, True 2/2

## UPX stub tokens (files with the token, clean / malware)

`//upx.sf.net` 45/45, `/dev/shm` 2/2, `/proc/self/exe` 50/30, `1996-2013` 1/1, `1996-2017` 12/12, `1996-2018` 2/2, `1996-2020` 3/3, `1996-2024` 19/19, `1996-2025` 8/8, `3.91` 1/1, `3.94` 12/12, `3.95` 2/2, `3.96` 3/3, `4.22` 14/14, `4.24` 5/5, `5.02` 8/8, `all` 45/45, `copyright` 45/45, `executable` 45/45, `failed.` 54/27, `file` 45/45, `http` 45/45, `info` 47/47, `memfd_create` 2/2, `needs` 2/2, `o_tmpfile` 2/2, `packed` 45/45, `packer` 45/45, `prot_exec` 54/27, `prot_write` 54/27, `reserved.` 45/45, `rights` 45/45, `team.` 45/45, `the` 45/45, `this` 45/45, `upx` 45/45, `upx-5.0` 2/2, `wants` 2/2, `with` 45/45

## Remaining differences

- 16 packed malware files are cut short (file shorter than its LOAD segments; mirai mips 1, mirai mipsel 1, mozi mips 9, mozi mipsel 5). Their twins are complete: they show the same headers (no PackHeader, no `$Id`, no banner, one `UPX!`) with those parts zeroed, but keep the rest of the UPX loader and its texts.
- 1 malware file ends in 63952 zero bytes after its PackHeader; its twin has the same number of zero bytes appended.
- `UPX!` count differs for x86_64 c64e3449987c (3.91): malware 4, twin 3. The extra copy sits inside the packed data and depends on the packed program's layout; UPX 3.91 packs only one of the clean x86_64 programs.
- With the `UPX!` count added to the recipe, the clean multiset is not contained on: x86_64.
- Loader size stored in l_info: twin and malware differ by median 4 bytes, max 260; 16 of 79 pairs have the identical loader (size and checksum). The largest gaps are the malware built with modified UPX releases (no `$Id`, smaller loader).
- l_info offset (it follows the number of program headers UPX writes, which depends on the packed program): differs in 18 of 79 pairs.
- The UPX loader's own texts come with the release that packed the twin, so a twin carries them where its malware lost them (cut short) or never had them (modified UPX build): `PROT_EXEC|PROT_WRITE failed.`: on 54 clean and 27 malware files; 27 twins carry it where their malware does not (malware cut short 16, malware from a modified UPX build 11); `/proc/self/exe`: on 50 clean and 30 malware files; 20 twins carry it where their malware does not (malware cut short 16, malware from a modified UPX build 4). Their tokens are also on packed malware (no clean-only token), but more often on clean files. A depth-3 tree that may also use their presence reaches AUROC 0.771 with one chip held out (not part of the PASS criterion, which uses the fields above).
- Tokens of printable runs next to stub texts, on clean files only (the bytes next to a text differ between UPX builds and programs): `/proc/self/`, `/proc/self/exen`, `/proc/self/exepc`, `/upx`, `_bupx`, `_upx`, `dupx`, `qupx`, `supx`, `upx5`, `upxk`, `upxpypzp`, `upxvrv`

Packed file size, median: clean 110,140 bytes, malware 56,160 bytes (the twins are chosen by the malware's unpacked size).
