# Roadmap status (resume file)

Last updated: 2026-11-30. Latest release **v0.1.1** (github.com/pwngoblin/babylon/releases/tag/v0.1.1). Everything below is committed on `main`. Milestones 01-04 (feeds and matcher, credentialed audits, UDP/native checks/speed, HTML/PDF reports) are all done; their spec files were removed and the outcomes are in the history section. The forward-looking plan is in [ROADMAP.md](ROADMAP.md).

## At a glance

| Area | State |
|---|---|
| Discovery, ports, services, TLS (Nmap + safe NSE) | done |
| Nuclei checks (+ `--deep`), native checks, active API probes (`--allow-active`) | done |
| CPE to CVE matching (NVD + cvelistV5, KEV, EPSS, backport-aware, web tech versions, KEV product watch) | done |
| Credentialed Linux audit over SSH (OSV, config rules) | done; RHEL family unit-tested only |
| UDP stage (17 ports, needs root) | done, unit-tested only |
| Root-cause grouping, confidence tiers, priority sort | done |
| Reports: MD, JSON, CSV, HTML, PDF | done |
| Web UI, usable without the CLI for unauthenticated scans (loopback, token, CSRF, sortable findings, compare, export) | done |
| Scope allow-list (`~/.babylon/scope.txt`) | done |
| Timing profiles (standard, fast-lan, polite) | done |
| Windows build | compiles, never run |
| Windows credentialed audit (WinRM + MSRC, 15 rules) | done; tested against a fake host only |
| Native infrastructure checks (~30: network services, SNMP, TLS, DB, Docker, Windows unauth) | done; mock-tested only |
| Linux hardening baseline (~30 rules incl. Docker) | done |
| Scheduler (`babylon serve` + Schedules page) | done |
| `.nessus` export | done (import not built) |
| Exploit availability tags (Exploit-DB, Metasploit metadata; `update-feeds --only exploitdb,metasploit`) | done; unit-tested; live feeds download and parse (33,568 Exploit-DB + 2,733 Metasploit CVE links) |
| macOS credentialed audit (patch level from Apple releases, end-of-support, 9 MAC rules) | done; settings parse checked against a real Mac, patch matching against the live Apple feed; not yet run over SSH against a Mac |
| Ground-truth lab (`babylon lab`, 28 services) | done; 19/19 measurable expectations, 0 false positives |
| CI, signed releases, SBOM | done (v0.1.1) |
| Homebrew vulnerability matching, triage, asset inventory | not built (see ROADMAP.md) |
| Web-app scanning (DAST) | out of scope, separate project |

Everything dated (what was built, measured and decided, newest sections last) is in [STATUS-LOG.md](STATUS-LOG.md). New dated entries go in [status-log/](status-log/README.md), one file each; keep this file to the table above and the standing rules.

## Standing rules
- Scan only hosts the user names. Lab containers are on 127.0.0.1. Never sweep a subnet.
- No Greenbone/OpenVAS or Tenable content. Non-destructive checks only. Credentials come from env vars per scan and are never stored.
