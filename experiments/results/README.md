# Experiment log

One folder per experiment. A result is never overwritten: a new question gets a new version. The code of each version has the git tag `experiment-vN`.

All experiments here are simulations with an invented engineer, run on the real model code. The findings are invented too, except in v4, which starts from real scans. They show what the ML *can* learn, not the accuracy of ASVA.

| Version | Question | Answer |
|---|---|---|
| [v1](v1/README.md) | Can the ML learn from an engineer's answers, and what does it need for that? | Yes, with 9 features and one answer per finding. With one answer per run, as the gate asked then, it learns almost nothing |
| [v2](v2/README.md) | Does `/reject` with the IDs of the bad findings solve the problem found in v1? | Yes: 96 to 97% right on all open findings, as good as answering every finding, against 49 to 85% without IDs. But most of that is memory, not prediction |
| [v3](v3/README.md) | Does the Random Forest add anything over simply remembering the answers? | Yes, as a second check: it cuts wrong releases by half or more, most of all when a service becomes exposed later. But its decisions are not fully repeatable |
| [v4](v4/README.md) | What happens in a whole year of promotions that starts from the real scans? | The gate rarely says DEPLOY by itself (8.5%). The forest still halves the wrong releases. Old approvals that are never asked again cause most of the wrong releases that remain |

To repeat a version exactly, check out its tag: since the fixed seed (after v3) the forest of the gate draws other random numbers.

Every README has the same parts: **why**, **expectation**, **setup**, **result**, **expectation against result**, **what we do with it**. The expectation is committed before the result is known (from v2 on).

## Not checked yet

Written after v3. Points 1, 2, 4, 5, 6 and 7 were then tested in [v4](v4/README.md); **3 and 8 are still open**. For 7, v4 shows the cost of holding Medium, not whether it would be right.

Found while looking back at v1 to v3. The numbers come from the 16 real scans of 27 December 2026.

| # | What | Why it matters |
|---|---|---|
| 1 | **Critical findings decide almost every run.** 15 of 16 real scans contain one, and Critical is always held | The ML can only change the answer HOLD or DEPLOY for the one other service. All experiments contain only High findings and count findings, not runs |
| 2 | **Repeatable decisions.** See v3 | Contradicts a sentence in the thesis. Fixed after v3: fixed seed, answers read in a fixed order |
| 3 | **Real answers.** Every engineer so far is invented or random | No statement about real accuracy is possible |
| 4 | **Real data is less varied.** 550 of 618 real High findings are packages, where every new CVE is held; in the simulation it is 60%. The deployment facts have only 3 combinations, one of them "unknown" | The ML can predict something new for only about 11%, and the advantage of the forest may be smaller |
| 5 | **Answers never expire** | An approval from last year still releases today, also when an exploit has become public since. Stays future work (owner's decision) |
| 6 | **More wrong answers, or several engineers who disagree.** Only 5% wrong answers were tested | One careless `/approve` accepts everything that is held |
| 7 | **Medium and Low are never held** | 892 real Medium findings pass without anybody being asked; nothing measures whether that is right |
| 8 | **`/reject` with IDs in the real flow** | Tested only on the laptop, not on GitHub or in the cluster |
