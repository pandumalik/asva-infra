# v4: a whole year of promotions, starting from the real scans

## Why

v1 to v3 counted single High findings in an invented world. The list "not checked yet" in the [log](../README.md) showed what that leaves out. v4 covers six of its points in one run:

| Point | Question | Setup |
|---|---|---|
| 1 | Critical is always held. How often does the gate say DEPLOY by itself, and does accepting one exact Critical CVE for 30 or 90 days change that? | `critical30`, `critical90`, `quiet`, `quietCritical90` |
| 2 | Are decisions repeatable with the fixed seed? | all |
| 4 | Does the forest still beat plain memory with the real mix of findings and deployments? | `today` against `memory` |
| 5 | What do expiring approvals bring, and what do they cost? | `expire90`, `expire30` |
| 6 | What if the engineer is wrong more often? | `wrong15`, `wrong30` against `today` (5%) |
| 7 | How many extra questions if Medium is held too? | `medium` |

The gate itself is not changed by this experiment. Accepting a Critical, expiring approvals and holding Medium exist only in the simulation.

## Setup

- Start: the Medium, High and Critical findings of the 16 real scans of 27 December 2026, with their real types and deployment facts. The data stays outside this repository.
- One year, four promotions a week, so each service about once a month. The models are trained again every week.
- New findings: 5.3 High or Critical per service and month, measured on six unchanged services between 21 November and 21 December 2026, and Medium in proportion. `quiet` has a tenth of that.
- **Assumed, not measured:** half of the weakness types must be fixed, the others are acceptable; 80% of the refused findings are fixed before the next promotion; 10% of the others disappear by ordinary updates; 0.2% of the CVEs get a public attack each week and must be fixed from then on.
- The engineer answers with `/approve` or `/reject ID ID`, and is wrong in 5% of the answers.
- Two rules for what must be fixed: the same for all services (`weakness`), or different per service (`team`). Control: `random`.
- 10 repeats. The first 12 weeks are left out of the numbers, because the gate has no answers yet.

## Expectation

Written before the run. Known before: the first and the last promotion of one repeat for three setups, seen while checking the script. All of them were HOLD.

| # | We expect | Because |
|---|---|---|
| 1 | The gate of today says DEPLOY by itself in less than 5% of the promotions | New findings and Critical findings are in almost every scan |
| 2 | Accepting a Critical for 90 days raises that by less than 5 points at the measured rate of new findings, and by more than 10 points in the quiet variant | At the measured rate a new finding holds the run anyway |
| 3 | No decision changes when the model is trained again on the same answers | Fixed seed |
| 4 | The forest still releases fewer findings wrongly than memory, but the gap is smaller than in v3 (there about half) | The real deployments are nearly all alike, so the forest has less to work with |
| 5 | Expiry after 90 days removes at least half of the released findings that have a public attack, and the engineer is asked at least 20% more | Old approvals are asked again |
| 6 | With 30% wrong answers, wrong releases are at least three times as many as with 5% | Every wrong approval stays until the finding disappears |
| 7 | Holding Medium at least doubles the number of questions | There are more Medium than High and Critical findings together |
