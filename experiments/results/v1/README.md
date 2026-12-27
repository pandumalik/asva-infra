# v1: can the ML learn from an engineer's answers?

**Yes, but not with one answer for the whole run, which is how the gate asked at that time.**

This is a simulation: the findings and the engineer are invented, the model code is the real one. It shows what the ML *can* learn. It is not the accuracy of ASVA.

## Why

In the gate, all High findings are held until a person answers, so it was unclear whether the ML does anything useful. A count on the 16 real scans showed that 618 High findings had only 14 different inputs with the 7 features of the thesis. Two features were added (service name and weakness type). v1 tests whether the ML then really learns over time, and what stops it.

## Expectation

These expectations were not written down before the run. They are taken from what was said while the test was designed, so they count less than those of later versions.

| # | We expected | Because |
|---|---|---|
| 1 | Accuracy rises over the rounds | The ML is retrained after every answer |
| 2 | 9 features are better than 7 | With 7, most findings look the same to the model |
| 3 | Control: with random answers, accuracy stays near 50% | There is nothing to learn; anything else means the test is broken |
| - | Nothing about one answer per run or the number of trees | Added only to have the gate as it is deployed, and for tuning |

## Result 1: which features does the model need?

Accuracy on High findings it has never seen, mean of the last ten of 100 rounds:

| The engineer decides by... | Always hold (no ML) | 7 features | 9 features |
|---|---|---|---|
| Deployment facts | 62% | **100%** | 90% |
| Weakness type and facts | 56% | 67% | **88%** |
| A different rule per service | 50% | 57% | **82%** |
| Random answers (control) | 51% | 49% | 51% |

The 9 features are the 7 of the thesis plus service name and weakness type (CWE or scanner rule).

![Accuracy per round with 7 and 9 features](figure-1-features.png)

## Result 2: how should the engineer answer?

Accuracy of the whole gate, with its safety rules, on a normal scan (old and new findings together):

| The engineer decides by... | One answer per run (today) | One answer per finding |
|---|---|---|
| Deployment facts | 78% | **92%** |
| Weakness type and facts | 60% | **92%** |
| A different rule per service | 50% | **92%** |

With one answer per run, a single bad finding makes `/reject` mark every held finding as bad, so the good ones are never learned.

The figure shows only findings never seen before. The gate stays lower there because it holds every new CVE on purpose.

![Accuracy per round for the ways of answering](figure-2-answers.png)

## Result 3: how many trees?

| The engineer decides by... | 50 trees | 10 trees | 1 tree (ID3) |
|---|---|---|---|
| Deployment facts | 90% | 90% | 87% |
| Weakness type and facts | 88% | 88% | 87% |
| A different rule per service | 82% | 82% | 83% |

It hardly matters.

## Expectation against result

| # | Expected | Result | Match |
|---|---|---|---|
| 1 | Accuracy rises | From 50-62% to 82-90% with 9 features | **Yes**, for the ML alone. **No** for the gate with one answer per run: 50-66% on new findings |
| 2 | 9 features beat 7 | +21 and +25 points where the rule needs weakness type or service, but 10 points **worse** where deployment facts are enough | **Partly**: extra features slow the learning of a simple rule |
| 3 | Control near 50% | 49-51% | **Yes** |
| - | (none) | One answer per run teaches almost nothing | **Surprise**, and the most important finding |
| - | (none) | 10 trees are as good as 50 | **Surprise** |

## What we do with it

- Keep the 9 features and the 50 trees.
- Let the engineer name the bad findings: `/reject CVE-2026-1234`. Tested in [v2](../v2/README.md).

## Setup

100 rounds of scan, decide, answer, retrain; 15 services; 5% of the answers wrong; 10 repeats; tested on 400 High findings never used for training. Only High findings, because Critical is always held and Low and Medium never are.

All measurements: `curve.csv`. Code: git tag `experiment-v1`. Run again from the repository root, about 10 minutes, into a new folder:

```bash
node experiments/learning-curve.js NEW_FOLDER 100 10 > summary.txt
node experiments/plot-learning-curve.js NEW_FOLDER   # writes the figures as SVG
```
