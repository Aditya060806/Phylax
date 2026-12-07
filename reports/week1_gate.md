# Week 1 gate: cross-chip overlap (5 Dec 2026)

**Question:** given a function compiled for chip A, can its representation pick out
the same function compiled for chip B, from 45 candidates? Chance = 2.2%.

Data: `samples/benign_bin/syscall_probe-*.elf`, our own benign build (zig cc, musl,
-O2, static), 45 functions present on all 6 chips. Run: `phylax gate`.

| Representation            | Mean top-1 match (15 chip pairs) |
|---------------------------|----------------------------------|
| Raw byte 2-grams          | 4.4%                             |
| P-code opcode counts      | 13.3%                            |
| **PHYLAX normalised n-grams** | **15.9%**                    |

- Same family, different byte order (MIPS BE vs LE): 77.8%. Raw bytes: 2.2%.
- Different families (e.g. ARM vs x86): 4–18%. Compilers pick different code for the
  same C, so function-by-function matching across families stays hard.
- Two other normalisations were tried: stripping flag bookkeeping (15.9%) and merging
  similar operations (15.6%). Neither helped, so the simpler one stays.

**Syscall recovery** finds the same nine probe syscalls (socket, bind, listen,
setsockopt, prctl, fork, setsid, kill, getpid) on all 6 chips. This is checked by
`tests/test_pipeline.py`. On i386 it needed the `CALL GS:[0x10]` vsyscall pattern.

## Decision
As the plan anticipated: **syscalls and strings are the main evidence, and P-code
n-grams support them.** The n-grams are still 3.6× better than raw bytes at
cross-chip matching, so they stay in the model. The leave-one-architecture-out (LOAO)
evaluation will show how much each block contributes (ablation in weeks 4–5).

Pitch wording: say "P-code makes chips *comparable*". Don't say "identical".
