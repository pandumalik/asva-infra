# v5: the same year again, after two repairs of the forest

## Why

A review after v4 found two faults in `app/utils/ml.js`. Both are repaired:

| Fault | Before | Now |
|---|---|---|
| Tied vote | With 25 trees for Hold and 25 for Ignore, the label counted second won, so a High finding could be released. The same in a leaf with as many Hold as Ignore answers | A tie decides nothing: the severity decides, so a High finding is held |
| Unfair draw | Each split looks at a few attributes drawn at random, but the draw preferred some: `severity` was considered in 45% of the first splits, `cweId` in 25%, fair is 33% | Every attribute has the same chance |

v5 repeats v4 to see whether the gate still behaves as before.

## Setup

As [v4](../v4/README.md), with the same start, events, engineer and mistakes, 10 repeats. Only two setups are run: `today` (the gate) and `memory` (no forest). The other setups of v4 answer questions that the repairs do not touch.

## Expectation

Written before the run.

| # | We expect | Because |
|---|---|---|
| 1 | `memory` gives exactly the numbers of v4 | It never asks the forest, so it shows whether anything else changed |
| 2 | `today`: the share of wrongly released findings changes by less than 0.5 points from 3.3% | Most of these are old approvals, which the forest cannot see |
| 3 | `today`: DEPLOY by itself changes by less than 1 point from 8.5% | Critical findings decide most runs |
| 4 | The forest still releases fewer findings wrongly than memory, in all 10 repeats | As in v3 and v4 |
| 5 | No decision changes when the model is trained again | Fixed seed |

## Result

Weeks 13 to 52, rule `weakness`:

| Setup | DEPLOY by itself | Questions per promotion | High and Critical findings wrongly released |
|---|---|---|---|
| v4, `today` | 8.5% | 3.17 | 3.34% |
| **v5, `today`** | 8.5% | 3.17 | 3.31% |
| `memory` (v4 and v5) | 8.8% | 3.12 | 6.94% |

Rule `team`: DEPLOY 9.2% in v4 and 9.0% now, wrongly released 3.64% and 3.60%.

## Expectation against result

| # | Expected | Result | Match |
|---|---|---|---|
| 1 | `memory` as in v4 | All 1,560 weekly rows identical | **Yes** |
| 2 | Wrongly released within 0.5 points of 3.3% | 0.03 points lower; single repeats between 0.38 lower and 0.33 higher | **Yes** |
| 3 | DEPLOY within 1 point of 8.5% | 0.02 points lower | **Yes** |
| 4 | Forest better than memory in all repeats | 10 of 10, for every rule | **Yes** |
| 5 | No change when trained again | 0 changes in 60 simulations | **Yes** |

## How to read this

The repairs make the forest correct, not more accurate: the difference is as small as chance. In the control `random` it asks a little more (3.68 against 3.60 per promotion) and releases a little less wrongly (5.1% against 5.4%), as expected when a tie holds. The conclusions of v4 stay as they are.

## What we do with it

- Keep the repairs.
- The other nine setups of v4 were not repeated.

`weeks.csv`, `summary.txt`, `run.json`. Code: git tag `experiment-v5`.
