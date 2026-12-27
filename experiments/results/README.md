# Experiment log

One folder per experiment. A result is never overwritten: a new question gets a new version. The code of each version has the git tag `experiment-vN`.

All experiments here are simulations with invented findings and an invented engineer, run on the real model code. They show what the ML *can* learn, not the accuracy of ASVA.

| Version | Question | Answer |
|---|---|---|
| [v1](v1/README.md) | Can the ML learn from an engineer's answers, and what does it need for that? | Yes, with 9 features and one answer per finding. With one answer per run, as the gate asked then, it learns almost nothing |
| [v2](v2/README.md) | Does `/reject` with the IDs of the bad findings solve the problem found in v1? | Yes: 96 to 97% right on all open findings, as good as answering every finding, against 49 to 85% without IDs. But most of that is memory, not prediction |

Every README has the same parts: **why**, **expectation**, **setup**, **result**, **expectation against result**, **what we do with it**. The expectation is committed before the result is known (from v2 on).
