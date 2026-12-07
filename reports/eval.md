# PHYLAX evaluation harness

## Corpus

| chip | benign | malicious | static | dynamic |
|---|---|---|---|---|
| aarch64 | 72 | 47 | 69 | 50 |
| arm | 77 | 73 | 101 | 49 |
| mips | 80 | 42 | 76 | 46 |
| mipsel | 80 | 85 | 118 | 47 |
| ppc | 74 | 58 | 85 | 47 |
| x86 | 74 | 62 | 87 | 49 |
| x86_64 | 77 | 77 | 97 | 57 |
| **total** | 534 | 444 | 633 | 345 |

## Model card

- LightGBM detector: 300 trees, max depth 6, learning rate 0.05, seed 1337.
- Equal weight per chip: every (chip, label) cell contributes equal total mass, so no architecture dominates and the benign:malicious imbalance is countered.
- Sigmoid-calibrated probabilities, so a "94%" verdict means about 94%.
- Lead feature blocks: **sys + str_dense + str_tokens** (chip-neutral by design).
- Chip-leak pruning (any single feature that predicts the chip more than noise would is dropped from the chosen blocks) is fitted inside every fold on that fold's training benign only, so no test row or held-out chip shapes the feature set: **2 to 112** column(s) dropped over 28 folds. The never-seen test, example reasons and chip-blindness probe use one pruner fitted on all core-chip benign: **5** column(s) dropped.
- Raw-bytes baseline: the same detector on the 4096-dim raw-byte vector, with block selection and pruning switched off.

## Feature blocks (ablation, for information)

The detector's blocks are fixed in advance: syscalls + strings, the two that barely reveal the chip. This leave-one-architecture-out ablation shows what shape and P-code would add; it is not used to choose, because choosing on the reported folds would flatter the result. 'added?' marks a >= 2 point gain whose 95% CI excludes zero: a candidate for the next pre-registered version.

| block set | mean LOAO detection@1%FPR | gain vs lead | gain 95% CI | added? |
|---|---|---|---|---|
| lead | 75.2% | - | - | (baseline) |
| lead+shape | 75.3% | +0.1% | [-2.6%, +1.9%] | no |
| lead+pcode | 72.8% | -2.4% | [-3.8%, +0.6%] | no |
| lead+shape+pcode | 74.7% | -0.5% | [-3.2%, +1.2%] | no |

Best-scoring set on these folds: lead. The detector itself always uses the pre-registered lead blocks (shape and P-code leak the chip; see the Week 3 probe).

## LOAO (leave-one-architecture-out vs raw bytes)

the headline: detection on a chip never seen in training.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.777 [0.669, 0.865] | 0.983 [0.976, 0.989] |
| raw-bytes baseline | 0.333 [0.255, 0.403] | 0.881 [0.861, 0.901] |

## leave-one-ISA-family-out

stricter: MIPS and MIPSel held out together, x86 and x86-64 together, so no sibling of the test chip is in training.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.822 [0.761, 0.881] | 0.978 [0.969, 0.986] |
| raw-bytes baseline | 0.014 [0.002, 0.036] | 0.731 [0.700, 0.762] |

## static-only

static malware against static benign only, so linkage cannot separate them.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.550 [0.452, 0.663] | 0.920 [0.899, 0.939] |
| raw-bytes baseline | 0.506 [0.437, 0.587] | 0.876 [0.849, 0.901] |

## held-out-family

each family tested with it absent from training: behaviour, not memorised families.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.568 [0.187, 0.680] | 0.939 [0.923, 0.953] |
| raw-bytes baseline | 0.547 [0.477, 0.613] | 0.924 [0.907, 0.938] |

## train-old/test-new

malware split by when it first appeared in the wild (older trains, newer tests): does it hold as malware evolves.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.470 [0.348, 0.613] | 0.950 [0.928, 0.969] |
| raw-bytes baseline | 0.508 [0.436, 0.702] | 0.914 [0.883, 0.941] |

## packed-vs-unpacked

train on unpacked malware, test on packed malware from other near-copy groups, with packed clean programs on both sides: packing alone must neither hide nor flag.

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.000 [0.000, 0.000] | 0.640 [0.531, 0.744] |
| raw-bytes baseline | 0.000 [0.000, 0.000] | 0.288 [0.197, 0.384] |

## random-labels

labels shuffled: a leak-free detector sits at chance (AUROC CI around 0.5).

| model | detection@1%FPR [95% CI] | AUROC [95% CI] |
|---|---|---|
| PHYLAX | 0.016 [0.000, 0.032] | 0.498 [0.462, 0.535] |
| raw-bytes baseline | 0.005 [0.000, 0.029] | 0.477 [0.440, 0.513] |

## Never-seen chips

Trained only on the core chips (arm, mips, mipsel, ppc, x86, x86_64, aarch64); tested on chips the model never trained on at all (e.g. SH4, m68k, SPARC). For each such chip that has its own clean programs, the 1%-false-alarm threshold is taken from THAT chip's own benign, so `detection@1%FPR` reads as: at a threshold where about 1% of this chip's clean programs alarm, what share of its malware is caught. The false-alarm column is the realised share of that chip's own benign above that threshold -- a real per-chip false-alarm rate on its own clean programs, not one borrowed from the core chips. CIs are 2000 bootstrap resamples of that chip's own benign and malware, stratified by label; with n clean programs the false-alarm rate moves in steps of 1/n.

| chip | benign | malware | PHYLAX detection@1%FPR | PHYLAX false-alarm | raw-bytes detection@1%FPR | raw-bytes false-alarm | PHYLAX detection 95% CI | PHYLAX AUROC [95% CI] | raw-bytes detection 95% CI | raw-bytes AUROC [95% CI] |
|---|---|---|---|---|---|---|---|---|---|---|
| m68k | 17 | 25 | 100.0% | 5.9% | 40.0% | 5.9% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [20.0%, 64.0%] | 0.631 [0.452, 0.793] |
| sh4 | 17 | 25 | 100.0% | 5.9% | 0.0% | 5.9% | [100.0%, 100.0%] | 1.000 [1.000, 1.000] | [0.0%, 32.0%] | 0.311 [0.162, 0.478] |
| sparc | 37 | 22 | 40.9% | 2.7% | 31.8% | 2.7% | [22.7%, 72.7%] | 0.928 [0.855, 0.980] | [18.2%, 68.2%] | 0.784 [0.639, 0.902] |

## Calibration

Reliability of the calibrated PHYLAX probability on pooled leave-one-architecture-out predictions: each bin's mean predicted probability against the observed positive rate.

| predicted prob. | n | mean predicted | observed positive rate |
|---|---|---|---|
| 0.0-0.1 | 472 | 0.017 | 0.028 |
| 0.1-0.2 | 31 | 0.152 | 0.258 |
| 0.2-0.3 | 21 | 0.248 | 0.476 |
| 0.3-0.4 | 14 | 0.352 | 0.214 |
| 0.4-0.5 | 15 | 0.435 | 0.533 |
| 0.5-0.6 | 11 | 0.558 | 0.545 |
| 0.6-0.7 | 12 | 0.663 | 0.833 |
| 0.7-0.8 | 15 | 0.752 | 0.600 |
| 0.8-0.9 | 35 | 0.865 | 0.914 |
| 0.9-1.0 | 352 | 0.980 | 0.980 |

## chip-blindness

A classifier tries to name the chip from each block, tested on packages it never saw. Chance (always guess the most common chip) = 15.0%. Lower is better.

| feature block | chip guessed correctly |
|---|---|
| raw bytes (baseline) | 94.9% |
| syscall profile | 30.5% |
| string + shape dense | 82.6% |
| P-code n-grams | 96.6% |
| string tokens | 23.0% |

Chip-leak pruning on the chosen blocks (sys + str_dense + str_tokens): **5** column(s) dropped.

| chosen blocks | chip guessed correctly |
|---|---|
| before pruning | 31.5% |
| after pruning | 27.9% |

## Example reasons

Top-5 plain-English drivers from a fitted detector:

- `a2d7c0399c622883fa1b473c76b8d55fa27982f0ce432fe6ab1c4679ff081303` (arm, malicious) P(malicious)=0.997
    - raises suspicion: a recurring embedded-string pattern (across the corpus, most often "option")
    - raises suspicion: an embedded string such as "host"
    - raises suspicion: a recurring embedded-string pattern (across the corpus, most often "libc.so")
    - raises suspicion: a recurring embedded-string pattern (across the corpus, most often "used")
    - raises suspicion: the getppid system call
- `a5340a8d91c751eff3cc9d1fd6c673c1730df92a04aa7ed6b7e72259d0f3bf12` (x86_64, malicious) P(malicious)=0.996
    - raises suspicion: an embedded string such as "host"
    - raises suspicion: a recurring embedded-string pattern (across the corpus, most often "libc.so")
    - raises suspicion: a recurring embedded-string pattern (across the corpus, most often "option")
    - raises suspicion: an embedded HTTP user-agent
    - raises suspicion: an embedded string such as "mozilla/5.0"
- `a4489b9a51f5c17df0f5631479e08fe593f73c6428ba5ad623aa7d31d88f6a24` (arm, benign) P(malicious)=0.004
    - lowers suspicion: an embedded string such as "libc.so"
    - lowers suspicion: an embedded string such as "option"
    - lowers suspicion: an embedded string such as "used"
    - lowers suspicion: an embedded string such as "valid"
    - lowers suspicion: a recurring embedded-string pattern (across the corpus, most often "host")
- `9cc10a9686d8424ffe6c7c105ba1a42737c1302ec4f61b14d114f10e97750fa1` (aarch64, benign) P(malicious)=0.004
    - lowers suspicion: an embedded string such as "libc.so"
    - lowers suspicion: an embedded string such as "option"
    - lowers suspicion: an embedded string such as "used"
    - lowers suspicion: an embedded string such as "valid"
    - lowers suspicion: a recurring embedded-string pattern (across the corpus, most often "host")

