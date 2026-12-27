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
