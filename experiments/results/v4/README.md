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
- One year. Every service is promoted **once a week**, as the owner reports for the real services: 832 promotions per repeat. The models are trained again every week.
- New findings: 5.3 High or Critical per service and month, measured on six unchanged services between 21 November and 21 December 2026, and Medium in proportion. `quiet` has a tenth of that.
- **Assumed, not measured:** half of the weakness types must be fixed, the others are acceptable; 80% of the refused findings are fixed before the next promotion; 2.4% of the others disappear each week by ordinary updates (about 10% a month); 0.2% of the CVEs get a public attack each week and must be fixed from then on.
- The engineer answers with `/approve` or `/reject ID ID`, and is wrong in 5% of the answers.
- Two rules for what must be fixed: the same for all services (`weakness`), or different per service (`team`). Control: `random`. To save time, `team` runs only for `today`, `memory` and `critical90`, and `random` only for `today` and `memory`.
- 10 repeats. The first 12 weeks are left out of the numbers, because the gate has no answers yet.

## Correction before the result

A first run was started at 11:13 with one promotion per service and **month**. The owner then said that promotions are mostly weekly, so it was stopped after about four minutes, before it had written any result. The code of that attempt has the tag `experiment-v4-monthly-stopped`. The expectation was adjusted to weekly promotions; the change is in row 2.

## Expectation

Written before the run. Known before: the first and the last promotion of one repeat for three setups in the monthly version, seen while checking the script. All of them were HOLD.

| # | We expect | Because |
|---|---|---|
| 1 | The gate of today says DEPLOY by itself in less than 5% of the promotions | New findings and Critical findings are in almost every scan |
| 2 | Accepting a Critical for 90 days raises that by 5 to 15 points at the measured rate of new findings, and by more than 30 points in the quiet variant | With weekly promotions, about 3 of 10 have no new High or Critical finding (1.2 new ones per week on average). Before the correction we expected less than 5 and more than 10 points |
| 3 | No decision changes when the model is trained again on the same answers | Fixed seed |
| 4 | The forest still releases fewer findings wrongly than memory, but the gap is smaller than in v3 (there about half) | The real deployments are nearly all alike, so the forest has less to work with |
| 5 | Expiry after 90 days removes at least half of the released findings that have a public attack, and the engineer is asked at least 20% more | Old approvals are asked again |
| 6 | With 30% wrong answers, wrong releases are at least three times as many as with 5% | Every wrong approval stays until the finding disappears |
| 7 | Holding Medium at least doubles the number of questions | There are more Medium than High and Critical findings together |
