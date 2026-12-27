# Experiment log

One folder per experiment. A result is never overwritten: a new question gets a new version. The code of each version has the git tag `experiment-vN`.

All experiments here are simulations with an invented engineer, run on the real model code. The findings are invented too, except in v4 and v5, which start from real scans. They show what the ML *can* learn, not the accuracy of ASVA.

| Version | Question | Answer |
|---|---|---|
| [v1](v1/README.md) | Can the ML learn from an engineer's answers, and what does it need for that? | Yes, with 9 features and one answer per finding. With one answer per run, as the gate asked then, it learns almost nothing |
| [v2](v2/README.md) | Does `/reject` with the IDs of the bad findings solve the problem found in v1? | Yes: 96 to 97% right on all open findings, as good as answering every finding, against 49 to 85% without IDs. But most of that is memory, not prediction |
| [v3](v3/README.md) | Does the Random Forest add anything over simply remembering the answers? | Yes, as a second check: it cuts wrong releases by half or more, most of all when a service becomes exposed later. But its decisions are not fully repeatable |
| [v4](v4/README.md) | What happens in a whole year of promotions that starts from the real scans? | The gate rarely says DEPLOY by itself (8.5%). The forest still halves the wrong releases. Old approvals that are never asked again cause most of the wrong releases that remain |
| [v5](v5/README.md) | Does the gate still behave the same after two repairs of the forest (tied votes, unfair draw of attributes)? | Yes: 3.31% wrongly released against 3.34% before, still about half of memory alone |

## Conclusion after v1 to v5

**ASVA is a safe gate with ML as a helper, not a gate that is run by ML.** The fixed rules and the remembered answers do most of the work. The Random Forest is a useful second check.

1. **The ML can learn, if every finding gets its own answer.** One answer per run teaches almost nothing (v1). `/reject` with IDs gives the same knowledge as answering every finding, with one comment (v2).
2. **Most of the good result is memory.** With IDs, 96 to 97% of the decisions on open findings are right, but only 60 to 69% on findings never seen before (v2). That is intended: a new CVE is always held for a person.
3. **The forest earns its place by preventing wrong releases.** It has about half as many as memory alone: 3.3% against 6.9% in the simulated year (v4). In v1, 10 trees and even a single tree were about as good as 50 on new findings.
4. **The gate rarely says DEPLOY by itself:** 8.5% of promotions (v4). One reason is that 15 of the 16 real scans contain a Critical, which is always held.
5. **The quality of the answers matters more than the model.** With 30% wrong answers, wrong releases rise from 3.3% to 14.5%, while the gate says DEPLOY *more* often (v4). So the number of automatic DEPLOYs never shows that the gate works well.
6. **The largest remaining risk is an old approval.** 81% of the wrong releases in v4 were right when they were approved and got a public attack later. This is vulnerability drift again, now in the decision instead of the scan. How often it happens depends on the assumed attack rate.

**What changed in the gate because of the experiments:** `/reject` with IDs (after v1) a fixed random seed (after v3), and two repairs (after v4): a tied vote holds a High finding, and every attribute is drawn with the same chance. The seed is the constant `1` in `app/utils/ml.js`. It is an arbitrary number, not tuned, and other seeds were not compared.

**What stays future work** (owner's decision): approvals that expire, and accepting one exact Critical for a limited time.

**What these experiments cannot say:** how accurate ASVA is. That needs real findings, labelled by real engineers.

### What this means for the thesis and the papers

No reported result changes: the replay had no engineer labels, so every decision there came from the failsafe rule. These statements were made more exact on 27 December 2026:

| Statement | Made more exact because |
|---|---|
| A decision is deterministic and reproducible | Only with a fixed seed, once the forest is trained on answers (v3) |
| The engineer's decision is the training label | It is needed per finding, not per run (v1, v2) |
| Random Forest is robust against wrong labels | A reason from the literature, not a result; wrong answers still did much damage (v4) |
| A High is released only through learned decisions | With the 7 features of the thesis, an approval can also release a new High with the same feature values. The rule per CVE or scanner rule in this repository prevents that for packages; a new code or configuration finding under an approved scanner rule is still released |
| All High and Critical findings are held | True before any answers exist. Later an approved High may be released, a Critical never |

## How to repeat a version

To repeat a version exactly, check out its tag: since the fixed seed (after v3) and the repairs (after v4) the forest of the gate draws other random numbers.

Every README has the same parts: **why**, **expectation**, **setup**, **result**, **expectation against result**, **what we do with it**. The expectation is committed before the result is known (from v2 on).

## Checked and still open

Written after v3 while looking back at v1 to v3, updated after v4. The numbers come from the 16 real scans of 27 December 2026. The numbering is kept, because [v4](v4/README.md) refers to it.

**Still open**

| # | What | Why it matters |
|---|---|---|
| 3 | **Real answers.** Every engineer so far is invented or random | No statement about real accuracy is possible |
| 8 | **`/reject` with IDs in the real flow** | Tested only on the laptop, not on GitHub or in the cluster |

**Tested in v4**

| # | What | Why it mattered | Result |
|---|---|---|---|
| 1 | Critical findings decide almost every run | 15 of 16 real scans contain one, and v1 to v3 had only High findings and counted findings, not runs | 8.5% DEPLOY by itself. Accepting an exact Critical for 90 days would give 22.5% |
| 2 | Repeatable decisions | In v3, 0.6 to 2.5% of the decisions changed when trained again | Fixed with the seed: 0 changes in 160 simulations |
| 4 | Real data is less varied | 550 of 618 real High findings are packages, where every new CVE is held; in v1 to v3 it was 60% | The advantage of the forest did not shrink: still about half the wrong releases |
| 5 | Answers never expire | An old approval still releases a finding after an exploit became public | Expiry after 90 days: wrong releases from 3.3% to 0.9%, but 40% more questions. Future work |
| 6 | More wrong answers | v1 to v3 had only 5% | 15% wrong: 5.8% wrongly released. 30% wrong: 14.5%. Several engineers who disagree were **not** tested |
| 7 | Medium and Low are never held | 892 real Medium findings pass without anybody being asked | Holding Medium costs 43% more questions. Whether it would be **right** is still unknown |
