# 2026-12-12 — Lines lost in merge resolutions, restored; merges made safer

## What happened
PRs #177–#183 all touched the same few lines, so each one conflicted with main after the one before it merged. The
conflicts were resolved in GitHub's web editor ("Merge branch 'main' into …"), and every resolution kept the branch's
version of a conflicting line and dropped main's:

| Lost in | What | Effect on main |
|---|---|---|
| #181's main merge | `tlsHostname` in `Builtin()`, `"tls-hostname"` compliance mapping | "TLS Certificate Does Not Match the Host Name" (#179) never ran |
| #182's main merge | `"ssh-keys"` compliance mapping | `TestEveryMappedCheckExists` failed on main |
| several | six CHANGELOG lines (#177, #179–#182) | changelog incomplete |

No other file lost a line: every added line of #177–#183 outside the CHANGELOG was checked against main.

## Why it happens nearly every time
Git conflicts on whole lines. Every track adds:
- a check to one long registration line in `internal/native/checks.go`;
- a mapping to one long line in `internal/compliance/mapping.go`;
- a bullet at the same end of `### Added` in `CHANGELOG.md`.

Two branches doing that always conflict, and resolving by picking a side silently deletes the other's entry.

## Fix
- Restored the registration, both mappings and the CHANGELOG lines.
- `checks.go` and the network-check block of `mapping.go` are now one entry per line, sorted, so new entries land on
  their own lines and usually merge without conflict.
- `.gitattributes`: `CHANGELOG.md merge=union`, so local merges keep both sides of the changelog automatically
  (verified in a scratch repo). GitHub's web editor ignores this.
- New test `TestEveryDefinedCheckIsRegistered` parses the native package and fails if any `Check{ID: …}` literal is
  not returned by `Builtin()`; it fails on main as it was and passes now.

## Also fixed
SSH protocol 1 was reported twice: pack rule BBL-TCP-0001 (port-22 banner) and the `ssh-keys` check from #181
(Nmap `sshv1`, any port, with CVEs). The pack rule is retired; its ID stays reserved.

## Process rule
Branches are brought up to date with main locally (`git merge origin/main`, tests, push) before the user merges, so
no conflict is ever resolved in the browser. After a round of merges, every remaining open PR gets main merged in
locally.

Progress scores: unchanged.
