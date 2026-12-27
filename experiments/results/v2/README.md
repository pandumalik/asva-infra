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
