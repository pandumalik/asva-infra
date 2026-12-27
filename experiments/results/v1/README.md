# Can the ML learn from an engineer's answers?

**Yes, but not with one answer for the whole run, which is how the gate asks today.**

This is a simulation: the findings and the engineer are invented, the model code is the real one. It shows what the ML *can* learn. It is not the accuracy of ASVA.

## 1. Which features does the model need?

Accuracy on High findings it has never seen, mean of the last ten of 100 rounds:

| The engineer decides by... | Always hold (no ML) | 7 features | 9 features |
|---|---|---|---|
| Deployment facts | 62% | **100%** | 90% |
| Weakness type and facts | 56% | 67% | **88%** |
| A different rule per service | 50% | 57% | **82%** |
| Random answers (control) | 51% | 49% | 51% |

The 9 features are the 7 of the thesis plus service name and weakness type (CWE or scanner rule).

![Accuracy per round with 7 and 9 features](figure-1-features.png)

## 2. How should the engineer answer?

Accuracy of the whole gate, with its safety rules, on a normal scan (old and new findings together):

| The engineer decides by... | One answer per run (today) | One answer per finding |
|---|---|---|
| Deployment facts | 78% | **92%** |
| Weakness type and facts | 60% | **92%** |
| A different rule per service | 50% | **92%** |

With one answer per run, a single bad finding makes `/reject` mark every held finding as bad, so the good ones are never learned.

The figure shows only findings never seen before. The gate stays lower there because it holds every new CVE on purpose.

![Accuracy per round for the ways of answering](figure-2-answers.png)

## 3. How many trees?

| The engineer decides by... | 50 trees | 10 trees | 1 tree (ID3) |
|---|---|---|---|
| Deployment facts | 90% | 90% | 87% |
| Weakness type and facts | 88% | 88% | 87% |
| A different rule per service | 82% | 82% | 83% |

It hardly matters.

## How it was done

100 rounds of scan, decide, answer, retrain; 15 services; 5% of the answers wrong; 10 repeats; tested on 400 High findings never used for training. Only High findings, because Critical is always held and Low and Medium never are.

All measurements: `curve.csv`. Run again from the repository root, about 10 minutes:

```bash
node experiments/learning-curve.js experiments/results 100 10 > summary.txt
node experiments/plot-learning-curve.js experiments/results   # writes the figures as SVG
```
