# GitHub issues follow a finding through its life (#90, 2026-12-11)

The GitHub-issue notifier (one issue per new finding, private repositories by default, token from an environment
variable) only ever created issues and skipped findings that had an open one. Against #90's "Done when":
- **Identity:** the issue marker is now derived from the finding id (one per fingerprint in the database), not host,
  port and title, so a title that changes between scans (a version string, a "(Debian package)" suffix) no longer opens
  a second issue. Issues opened with the old marker are still recognised.
- **Update instead of duplicate:** a finding that is new again (missing from the scan before) gets a comment on its
  open issue; if the issue was closed, it is reopened with a comment (a regression, not a duplicate).
- **Resolution:** a notifiable finding that a later scan no longer sees gets a comment on its open issue. Closing is
  opt-in (`close_resolved: true`), because "not seen" can also mean the scan did not reach the host. Such a scan sends
  no webhook or email message, as before.
- **Tokens:** only in the Authorization header; tests check no request URL and no error carries it.

Verified against a fake GitHub API (issues, comments, PATCH state, pull requests in the list ignored) in
`internal/notify/github_test.go`. Not verified against github.com itself, and Jira is not started. Score unchanged.
