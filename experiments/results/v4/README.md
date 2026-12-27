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

## Result

Weeks 13 to 52, rule `weakness`:

| Setup | DEPLOY by itself | Questions per promotion | of these asked before | High and Critical findings wrongly released |
|---|---|---|---|---|
| **Gate of today** | 8.5% | 3.2 | 1.9 | 3.3% |
| Memory only, no forest | 8.8% | 3.1 | 1.8 | 6.9% |
| Approvals expire after 90 days | 4.1% | 4.5 | 3.1 | **0.9%** |
| Approvals expire after 30 days | 0.9% | 6.5 | 5.2 | 0.3% |
| Critical accepted for 30 days | 17.2% | 2.0 | 0.7 | 3.3% |
| Critical accepted for 90 days | **22.5%** | **1.6** | 0.3 | 3.6% |
| 15% wrong answers | 12.1% | 2.3 | 0.9 | 5.8% |
| 30% wrong answers | 13.1% | 2.1 | 0.7 | 14.5% |
| Medium held too | 1.8% | 4.5 | 1.9 | 3.3% |
| Few new findings | 49.5% | 0.9 | 0.8 | 5.2% |
| Few new findings, Critical accepted for 90 days | 80.5% | 0.3 | 0.2 | 5.0% |

![Three measures for every setup](figure-6-one-year.png)

The rule `team` gives nearly the same: 9.2% DEPLOY and 3.6% wrongly released today, 7.2% wrongly released with memory only, 22.4% DEPLOY with Critical accepted for 90 days.

Wrongly released are findings that must be fixed. The same finding counts again in every promotion until it is gone.

## Expectation against result

| # | Expected | Result | Match |
|---|---|---|---|
| 1 | DEPLOY by itself in less than 5% | 8.5% | **No**, still rare, but more than expected |
| 2 | Critical accepted for 90 days: +5 to 15 points, more than +30 in the quiet variant | +14.0 and +31.0 points | **Yes**, the second one only just (20 to 39 in single repeats) |
| 3 | No decision changes when trained again | 0 changes in 160 simulations | **Yes** |
| 4 | The forest beats memory, by less than in v3 | 3.3% against 6.9% wrongly released, better in all 10 repeats. That is about half, as in v3 | **Partly**: it beats memory, but the gap did not shrink |
| 5 | 90 days: at least half of the released findings with a public attack gone, at least 20% more questions | 72% gone, 40% more questions | **Yes** |
| 6 | 30% wrong answers: at least three times as many wrong releases | 14.5% against 3.3%, more than four times | **Yes** |
| 7 | Holding Medium at least doubles the questions | +43%. In the first 12 weeks +65% | **No**, less than expected: Medium is asked once and then remembered |

## What nobody expected

- **A DEPLOY of the gate is not a clean bill.** 44% of the promotions that the gate of today released by itself contained at least one finding that should have been fixed.
- **Old approvals are the main reason.** 81% of the wrong releases are findings that were rightly accepted and got a public attack later. The gate never asks about them again.
- **18% of all promotions are held only because of Critical findings that the engineer had already accepted.** More than half of all questions had been answered before.
- **Careless answers look like success.** With more wrong answers the gate says DEPLOY more often and asks less, while more is wrongly released. The number of automatic DEPLOYs alone must never be used to show that the gate works well.

## How to read this

The start and the rate of new findings are real. What must be fixed, how fast teams fix it and how often a public attack appears are assumed. The share of wrong releases depends directly on the assumed attack rate: without any public attack, today's 3.3% would be about 0.6%. So the comparison between setups is more reliable than the absolute numbers. None of this is the accuracy of ASVA.

## What we do with it

- The gate stays as it is (decision of the owner, 27 December 2026).
- Expiring approvals and accepting one exact Critical for a limited time stay future work, now with numbers for the reason: one makes the gate safer, the other asks less. They were not tested together.
- Points 3 (real engineers) and 8 (`/reject` with IDs on GitHub) are still open.

## Files

`weeks.csv` (totals per week over all services), `summary.txt`, `run.json`. Code: git tag `experiment-v4`; after the run the script was changed to write weekly totals only, and three simulations were repeated with identical rows. The single promotions are kept outside this public repository, because their first week shows the finding counts of real services.
