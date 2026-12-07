# Week 2: benign corpus report

385 benign programs with features, across 7 chips and 61 packages. Sources: debian-static, openwrt-23.05.5, zig-musl-opensource, zig-musl-selfbuilt.

| chip | benign | malicious | static | dynamic |
|---|---|---|---|---|
| aarch64 | 55 | 0 | 11 | 44 |
| arm | 55 | 0 | 11 | 44 |
| mips | 55 | 0 | 11 | 44 |
| mipsel | 55 | 0 | 11 | 44 |
| ppc | 55 | 0 | 11 | 44 |
| x86 | 55 | 0 | 11 | 44 |
| x86_64 | 55 | 0 | 11 | 44 |
| **total** | 385 | 0 | 77 | 308 |

## Lifting quality

| chip | median size (KB) | median instructions | undecodable bytes | dropped as data | MIPS16 / Thumb share | files with a syscall profile |
|---|---|---|---|---|---|---|
| aarch64 | 136 | 15771 | 3.83% | 15.2% | 0% | 52/55 |
| arm | 111 | 18087 | 0.87% | 8.1% | 4% | 50/55 |
| mips | 131 | 20401 | 0.28% | 14.0% | 32% | 51/55 |
| mipsel | 131 | 20097 | 0.32% | 13.1% | 31% | 51/55 |
| ppc | 173 | 21166 | 4.81% | 13.4% | 0% | 52/55 |
| x86 | 112 | 17881 | 0.00% | 0.0% | 0% | 50/55 |
| x86_64 | 125 | 14261 | 0.00% | 0.0% | 0% | 51/55 |

## Instruction-mode check

Each 512-byte window is lifted in one mode (MIPS32 or MIPS16; ARM or Thumb). Two independent truths check that choice: function symbols that record their mode, and the targets of mode-switching calls (`jalx`, `blx`), which always land in the other mode. Unlifted = the address fell in a window dropped as data.

| chip | symbols: right mode | wrong mode | unlifted | switch calls: right | wrong | unlifted |
|---|---|---|---|---|---|---|
| arm | 4910 (98.9%) | 53 | 1 | 1 (50.0%) | 1 | 81 |
| mips | 5190 (98.9%) | 56 | 274 | 0 (0.0%) | 4 | 1374 |
| mipsel | 5164 (98.9%) | 57 | 299 | 0 (0.0%) | 5 | 909 |

## Chip-Blindness probe

A classifier tries to name the chip from each block, tested on packages it never saw. Chance (always guess the most common chip) = 14.3%. Lower is better for PHYLAX.

| feature block | chip guessed correctly |
|---|---|
| raw bytes (baseline) | 100.0% |
| PHYLAX: all features | 95.1% |
| PHYLAX: syscall profile | 25.2% |
| PHYLAX: string + shape dense | 84.4% |
| PHYLAX: P-code n-grams | 95.8% |
| PHYLAX: string tokens | 19.5% |

## Linkage probe

Same idea for linkage: 77 static and 308 dynamic programs. Balanced accuracy, so 50% = cannot tell. IoT malware is almost always static, so a block that separates linkage well could let the detector learn 'static = malicious'.

| feature block | static vs dynamic (balanced accuracy) |
|---|---|
| raw bytes (baseline) | 97.2% |
| PHYLAX: all features | 95.8% |
| PHYLAX: syscall profile | 75.8% |
| PHYLAX: string + shape dense | 78.1% |
| PHYLAX: P-code n-grams | 95.1% |
| PHYLAX: string tokens | 84.1% |
