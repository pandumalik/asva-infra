# v2: does naming the bad findings teach the ML better?

## Why

v1 showed that the gate learns almost nothing from one answer for the whole run: a single bad finding makes `/reject` mark every held finding as bad. One answer per finding worked, but nobody wants to answer 40 findings one by one.

So the gate got a new answer, `/reject CVE-2026-1234 KSV-0104`: it still stops the promotion, but refuses only the named findings and accepts the others. v2 tests whether this is enough.

## Expectation

Written on 27 December 2026 while the run was still going, before its result was seen. One short try was already known: one repeat of "weakness type and facts" ended at 98% with 0.7% unsafe releases.

Accuracy here is measured on all open High findings of the 15 services, old and new, over the last ten of 100 rounds.

| # | We expect | Because |
|---|---|---|
| 1 | `/reject` with IDs is at most 5 points worse than one answer per finding, for all three real rules | The engineer gives nearly the same information, only per ID instead of per finding |
| 2 | It is at least 10 points better than `/reject` without IDs for "weakness type" and "own rule per service" | There good and bad findings are mixed in one run, which plain `/reject` cannot express |
| 3 | At most 2% of the findings are released although they should be held | 5% of the simulated answers are wrong, but a release needs more approvals than refusals |
| 4 | Control: with random answers, findings never seen before stay near 50% | There is nothing to learn |
| 5 | The three setups that were also in v1 give exactly the same numbers as in v1 | Same code path and same random numbers; otherwise v1 and v2 cannot be compared |

## Setup

Same as [v1](../v1/README.md): 100 rounds of scan, decide, answer, retrain; 15 services; 5% of the answers wrong; 10 repeats. In `/reject` with IDs, the simulated engineer names every held finding that should be held. The meaning of the answers comes from the real gate code (`scripts/answers.js`).

New in v2 is the measurement on **all open High findings of the 15 services**. v1 measured only the one service scanned in a round, and findings never seen before.

## Result

Accuracy on all open High findings, mean of the last ten rounds:

| The engineer decides by... | Always hold (no ML) | `/reject` without IDs | **`/reject` with IDs** | One answer per finding |
|---|---|---|---|---|
| Deployment facts | 64% | 85% | **96%** | 96% |
| Weakness type and facts | 55% | 63% | **97%** | 97% |
| A different rule per service | 49% | 49% | **97%** | 97% |
| Random answers (control) | 50% | 51% | 81% | 81% |

After 25 rounds, `/reject` with IDs is already at 88 to 90% for the three real rules, and after 50 rounds at about 95%.

![Accuracy per round for the ways of answering](figure-3-named.png)

## Expectation against result

| # | Expected | Result | Match |
|---|---|---|---|
| 1 | At most 5 points worse than one answer per finding | 0.1 points or less on average, 0.6 in the worst repeat | **Yes** |
| 2 | At least 10 points better than plain `/reject` in the two mixed cases | +34 and +48 points | **Yes**, much more than expected |
| 3 | At most 2% wrongly released | 1.2 to 1.6% on average for the real rules, but up to 2.9% in single repeats; 4.6% in the control | **On average yes**, not in every repeat |
| 4 | Control stays near 50% on findings never seen before | 50.3% | **Yes** |
| 5 | Same numbers as v1 for the three shared setups | All 8,920 shared measurements identical | **Yes** |

## How to read this

**Most of the 97% is memory, not prediction.** The control shows it: with random answers there is nothing to learn, yet the gate reaches 81% on open findings, because it remembers what it was told about each one. On findings never seen before, `/reject` with IDs reaches only 60 to 69%, against 50 to 62% for always holding. That is intended: the gate holds every new CVE for a person.

## What we do with it

- Keep `/reject` with IDs. It gives the gate the same knowledge as answering every finding, with one comment.
- Open question for a next version: does the Random Forest add anything over simply remembering the answers? v2 cannot tell them apart.

All measurements: `curve.csv`, `summary.txt`, `run.json`. Code: git tag `experiment-v2`. The run took 17 minutes. `run.json` reports uncommitted changes: only the script that draws the chart was being edited.
