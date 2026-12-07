# PHYLAX evaluation harness

## Corpus

| chip | benign | malicious | static | dynamic |
|---|---|---|---|---|
| aarch64 | 66 | 47 | 63 | 50 |
| arm | 66 | 73 | 90 | 49 |
| mips | 66 | 42 | 62 | 46 |
| mipsel | 66 | 85 | 104 | 47 |
| ppc | 66 | 58 | 77 | 47 |
| x86 | 66 | 62 | 79 | 49 |
| x86_64 | 66 | 77 | 86 | 57 |
| **total** | 462 | 444 | 561 | 345 |

## Model card

- LightGBM detector: 300 trees, max depth 6, learning rate 0.05, seed 1337.
- Equal weight per chip: every (chip, label) cell contributes equal total mass, so no architecture dominates and the benign:malicious imbalance is countered.
- Sigmoid-calibrated probabilities, so a "94%" verdict means about 94%.
- Lead feature blocks: **sys + str_dense + str_tokens** (chip-neutral by design).
- Chip-leak pruning (any single feature that predicts the chip more than noise would is dropped from the chosen blocks) is fitted inside every fold on that fold's training benign only, so no test row or held-out chip shapes the feature set: **1 to 79** column(s) dropped over 28 folds. The never-seen test, example reasons and chip-blindness probe use one pruner fitted on all core-chip benign: **1** column(s) dropped.
- Raw-bytes baseline: the same detector on the 4096-dim raw-byte vector, with block selection and pruning switched off.

## Feature blocks (ablation, for information)

The detector's blocks are fixed in advance: syscalls + strings, the two that barely reveal the chip. This leave-one-architecture-out ablation shows what shape and P-code would add; it is not used to choose, because choosing on the reported folds would flatter the result. 'added?' marks a >= 2 point gain whose 95% CI excludes zero: a candidate for the next pre-registered version.

| block set | mean LOAO detection@1%FPR | gain vs lead | gain 95% CI | added? |
|---|---|---|---|---|
| lead | 87.2% | - | - | (baseline) |
| lead+shape | 85.1% | -2.1% | [-4.6%, +1.8%] | no |
| lead+pcode | 85.2% | -2.0% | [-7.5%, +1.9%] | no |
| lead+shape+pcode | 83.7% | -3.5% | [-8.6%, -0.2%] | no |

Best-scoring set on these folds: lead. The detector itself always uses the pre-registered lead blocks (shape and P-code leak the chip; see the Week 3 probe).

## LOAO (leave-one-architecture-out vs raw bytes)

the headline: detection on a chip never seen in training.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.827 [0.736, 0.919] | 0.989 [0.984, 0.994] |
| raw-bytes baseline | 0.462 [0.369, 0.547] | 0.929 [0.913, 0.944] |

## leave-one-ISA-family-out

stricter: MIPS and MIPSel held out together, x86 and x86-64 together, so no sibling of the test chip is in training.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.863 [0.784, 0.935] | 0.985 [0.977, 0.992] |
| raw-bytes baseline | 0.027 [0.014, 0.043] | 0.766 [0.734, 0.797] |

## static-only

static malware against static benign only, so linkage cannot separate them.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.388 [0.265, 0.617] | 0.903 [0.876, 0.928] |
| raw-bytes baseline | 0.688 [0.572, 0.737] | 0.927 [0.906, 0.946] |

## held-out-family

each family tested with it absent from training: behaviour, not memorised families.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.541 [0.185, 0.682] | 0.952 [0.939, 0.963] |
| raw-bytes baseline | 0.300 [0.245, 0.424] | 0.928 [0.912, 0.943] |

## train-old/test-new

malware split by when it first appeared in the wild (older trains, newer tests): does it hold as malware evolves.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.895 [0.691, 0.950] | 0.971 [0.950, 0.988] |
| raw-bytes baseline | 0.674 [0.608, 0.812] | 0.934 [0.907, 0.959] |

## packed-vs-unpacked

train on unpacked malware, test on packed malware from other near-copy groups, with packed clean programs on both sides: packing alone must neither hide nor flag.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.360 [0.160, 0.560] | 0.826 [0.709, 0.913] |
| raw-bytes baseline | 0.000 [0.000, 0.000] | 0.410 [0.313, 0.503] |

## random-labels

labels shuffled: a leak-free detector sits at chance (AUROC CI around 0.5).

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.005 [0.000, 0.018] | 0.505 [0.468, 0.542] |
| raw-bytes baseline | 0.018 [0.007, 0.032] | 0.501 [0.464, 0.538] |

## Never-seen chips

Trained only on the core chips (arm, mips, mipsel, ppc, x86, x86_64, aarch64); tested on chips the model never trained on at all (e.g. SH4, m68k, SPARC). For each such chip that has its own clean programs, the 1%-false-alarm threshold is taken from THAT chip's own benign, so `detection@1%FPR` reads as: at a threshold where about 1% of this chip's clean programs alarm, what share of its malware is caught. The false-alarm column is the realised share of that chip's own benign above that threshold -- a real per-chip false-alarm rate on its own clean programs, not one borrowed from the core chips. CIs are 2000 bootstrap resamples of that chip's own benign and malware, stratified by label; with n clean programs the false-alarm rate moves in steps of 1/n.

| chip | benign | malware | PHYLAX detection@1%FPR | PHYLAX false-alarm | raw-bytes detection@1%FPR | raw-bytes false-alarm | PHYLAX detection 95% CI | PHYLAX AUROC [95% CI] | raw-bytes detection 95% CI | raw-bytes AUROC [95% CI] |
|---|---|---|---|---|---|---|---|---|---|---|
| m68k | 8 | 25 | 100.0% | 12.5% | 4.0% | 12.5% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [0.0%, 24.0%] | 0.435 [0.190, 0.690] |
| sh4 | 8 | 25 | 100.0% | 12.5% | 0.0% | 12.5% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [0.0%, 16.0%] | 0.330 [0.105, 0.590] |
| sparc | 8 | 22 | 100.0% | 12.5% | 31.8% | 12.5% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [13.6%, 63.6%] | 0.659 [0.443, 0.852] |

## Calibration

Reliability of the calibrated PHYLAX probability on pooled leave-one-architecture-out predictions: each bin's mean predicted probability against the observed positive rate.

| predicted prob. | n | mean predicted | observed positive rate |
|---|---|---|---|
| 0.0-0.1 | 424 | 0.012 | 0.026 |
| 0.1-0.2 | 28 | 0.147 | 0.179 |
| 0.2-0.3 | 16 | 0.243 | 0.500 |
| 0.3-0.4 | 5 | 0.335 | 0.600 |
| 0.4-0.5 | 4 | 0.442 | 0.250 |
| 0.5-0.6 | 7 | 0.547 | 0.714 |
| 0.6-0.7 | 7 | 0.655 | 0.857 |
| 0.7-0.8 | 16 | 0.760 | 0.750 |
| 0.8-0.9 | 20 | 0.873 | 1.000 |
| 0.9-1.0 | 379 | 0.981 | 0.984 |

## chip-blindness

A classifier tries to name the chip from each block, tested on packages it never saw. Chance (always guess the most common chip) = 14.3%. Lower is better.

| feature block | chip guessed correctly |
|---|---|
| raw bytes (baseline) | 99.8% |
| syscall profile | 32.9% |
| string + shape dense | 87.2% |
| P-code n-grams | 96.3% |
| string tokens | 20.1% |

Chip-leak pruning on the chosen blocks (sys + str_dense + str_tokens): **1** column(s) dropped.

| chosen blocks | chip guessed correctly |
|---|---|
| before pruning | 31.4% |
| after pruning | 25.8% |

## Example reasons

Top-5 plain-English drivers from a fitted detector:

- `ff04f742261934a066f0b3404210e95c0f9a2975c525f294bceb6d48fff811f0` (x86, malicious) P(malicious)=1.000
    - raises suspicion: a recurring embedded-string pattern
    - raises suspicion: embedded HTTP request lines
    - raises suspicion: a recurring embedded-string pattern
    - raises suspicion: a recurring embedded-string pattern
    - raises suspicion: a recurring embedded-string pattern
- `0f50037a4a75241877efc3b33f243a4239995049fd459fff2b455dac8d33f300` (aarch64, malicious) P(malicious)=0.999
    - raises suspicion: a recurring embedded-string pattern
    - raises suspicion: embedded HTTP request lines
    - raises suspicion: a recurring embedded-string pattern
    - raises suspicion: a recurring embedded-string pattern
    - raises suspicion: a recurring embedded-string pattern
- `10a64f806d03359b64d1e3be39de8f7544ff834e2214f24ad516b89090c654f8` (ppc, benign) P(malicious)=0.003
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern
- `e09dc7b6be93140470091f9f149b92293087e4a59738894dd86da2aa51f3f606` (arm, benign) P(malicious)=0.003
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern
    - lowers suspicion: a recurring embedded-string pattern

