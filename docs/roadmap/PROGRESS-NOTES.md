# Notes for Claude: keeping the progress bar honest

The README shows an overall "progress toward a Nessus-class scanner" percentage. It is generated, and it must move only
when real evidence moves. Source of truth: the table in [PROGRESS.md](PROGRESS.md). Never edit the bar in README.md by
hand; edit the table and run `python3 -I scripts/progress.py` (use `--check` to verify nothing is stale).

## When to update
In the same PR as the work, whenever a track changes what is built or measured: a new check family, a holdout, a real-host
verification, a CI gate, a regression. Update the affected row's "Done %" and its "Why this score" text, run the script,
and commit PROGRESS.md and README.md together. Also mention the change (old to new percentage) in the PR body.

## Score ceilings (what the evidence allows)
| Evidence | Highest score |
|---|---|
| Not started | 0 |
| Partly built | 25 |
| Built, covered by unit/mock tests only | 50 |
| Built and verified on the lab or a real server/container | 75 |
| Measured against an independent oracle or holdout, and gated in CI | 90 |
| Verified across a matrix of real hosts in real use | 95-100 |

Rules:
- Never raise a score without a result in STATUS-LOG.md, an entry in status-log/ (or STATUS.md) that justifies it. "It compiles" or "tests pass against my own
  mock" does not clear the 50 ceiling.
- Lower a score when something regresses or a claim turns out unverified (for example a flaky gate, a failed real-host run).
- Weights are fixed at 100 total. Changing a weight, adding or removing an area is a decision for the user; propose it,
  do not do it silently.
- Keep the "Why" column short and honest, including the limits.
- Do not round up. The total is a weighted average, rounded to the nearest whole percent.
- Out-of-scope work (web-app scanning, exploitation) never counts.
