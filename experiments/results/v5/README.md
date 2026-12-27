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
