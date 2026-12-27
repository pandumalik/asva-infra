# v3: does the Random Forest add anything over simple memory?

## Why

In v2 the gate reached 96 to 97%, but most of that was memory: with random answers it still reached 81%. So an examiner can ask why a Random Forest is needed, if remembering the answers does the same. v3 compares both.

Two comparisons, because the forest has two possible jobs:

- **Inside the gate:** the deployed gate against the same gate without the forest (`memory`: a High finding is released when approvals outnumber refusals for the same CVE or rule in the same service). Here the forest can only turn a release back into a hold.
- **Predicting findings never seen before**, without the gate's rules: the forest against a plain majority vote per service and weakness type (`lookup`). Both get an answer for every finding.

New scenario, where memory should have a problem: after round 50, half of the services change whether they can be reached from the internet. The findings stay the same, but the right answer for them changes.

New measurement: at the end every setup is trained ten times on the same answers, to count the findings whose decision changes from one training to the next. The thesis says that the same artifact always gets the same decision.

## Expectation

Written before the run. Known before: short tries of single repeats, to find mistakes in the script. They showed about 79% (weakness rule) and 84% (deployment facts) for `lookup` on findings never seen before after 60 rounds, and no result for the comparison inside the gate.

| # | We expect | Because |
|---|---|---|
| 1 | Inside the gate the forest is at most 2 points better or worse than memory for the three real rules | It can only add holds, and the answers already decide most findings |
| 2 | On findings never seen before the forest is at least 5 points better than the majority vote for "deployment facts" and "weakness type" | It can carry over what it learned from one service to another |
| 3 | For "own rule per service" the majority vote is as good as the forest or better (within 3 points) | There is nothing to carry over between services |
| 4 | After the exposure change, the gate with the forest releases fewer findings wrongly than memory | The forest sees the changed exposure, memory does not |
| 5 | Some findings (more than 0, less than 5%) change their decision when the forest is trained again on the same answers; none do with memory | The forest draws random samples without a fixed seed |
| 6 | Control stays near 50% on findings never seen before | There is nothing to learn |

## Setup

Same as [v2](../v2/README.md): 100 rounds, 15 services, 5% of the answers wrong, 10 repeats. In the gate setups the engineer uses `/reject` with IDs.

## Result 1: inside the gate

All open High findings, mean of the last ten rounds:

| The engineer decides by... | Right: forest | Right: memory | Wrongly released: forest | Wrongly released: memory |
|---|---|---|---|---|
| Deployment facts | **96.1%** | 93.8% | **1.6%** | 4.4% |
| Weakness type and facts | **97.5%** | 96.1% | **1.3%** | 2.8% |
| A different rule per service | **97.3%** | 96.3% | **1.2%** | 2.6% |
| Exposure changes after round 50 | **94.8%** | 90.0% | **1.0%** | 6.3% |
| Random answers (control) | 81.3% | 88.9% | 4.6% | 6.4% |

The forest released fewer findings wrongly in all 10 repeats of every scenario. Directly after the exposure change (round 51) it had 5.5% wrongly released, memory 9.1%; at round 100 it was 1.0% against 6.1%.

![Forest and memory inside the gate](figure-4-memory.png)

## Result 2: findings never seen before, without the gate rules

| The engineer decides by... | Forest | Majority vote | Difference |
|---|---|---|---|
| Deployment facts | **90%** | 84% | +6.4 |
| Weakness type and facts | **88%** | 86% | +1.8 |
| A different rule per service | 82% | **84%** | -1.3 |
| Exposure changes after round 50 | **86%** | 81% | +5.1 |
| Random answers (control) | 51% | 52% | -0.2 |

![Forest and majority vote on unseen findings](figure-5-unseen.png)

## Result 3: same answers, trained again

Share of open findings that did not get the same decision in all ten trainings: 0.6 to 1.7% for the gate with the three real rules, 2.5% after the exposure change (5.7% in the worst repeat), 7.1% in the control. Memory and majority vote: 0%.

## Expectation against result

| # | Expected | Result | Match |
|---|---|---|---|
| 1 | Inside the gate, forest and memory differ by at most 2 points | +2.3, +1.4 and +1.0 points for the forest | **Mostly**: slightly more in one case, always in favour of the forest |
| 2 | Forest at least 5 points better on unseen findings, for "deployment facts" and "weakness type" | +6.4 and +1.8 points | **Partly**: not for "weakness type" |
| 3 | Majority vote as good or better for "own rule per service" | 1.3 points better | **Yes** |
| 4 | Forest releases fewer wrongly after the exposure change | 1.0% against 6.3% | **Yes**, a clear difference |
| 5 | More than 0 and less than 5% of the decisions change when trained again | 0.6 to 2.5% on average, 7.1% in the control | **Yes** for the real rules, **no** for the control |
| 6 | Control near 50% on unseen findings | 50 to 52% | **Yes** |

## How to read this

- **The forest earns its place as a second check, not as the main brain.** Memory of the answers does most of the work. The forest catches about half or more of the releases that memory gets wrong, because of a wrong answer or a changed deployment.
- **The price:** decisions are not fully repeatable. The thesis says that the same artifact always gets the same decision. That is not true when the model is trained again in between, which also happens at every start of the gate.
- The majority vote does not look at deployment facts. A vote that does could come closer to the forest; this was not tested.

## What we do with it

- Keep the Random Forest.
- Proposed: give the forest a fixed random seed, so that the same answers always give the same decisions. Done after v3.

All measurements: `curve.csv`, `summary.txt`, `run.json`. Code: git tag `experiment-v3`. The setup `gateNamed` gives the same numbers as in v2 (all 4,880 shared measurements, together with `hold`).
