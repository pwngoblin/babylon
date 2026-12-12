# Progress toward a Nessus-class scanner

This is Babylon's own estimate, not a benchmark, and it answers one question: **how much of what a Nessus user gets
could Babylon replace today?** Each area has a weight (how much of Nessus's value it is). Its score is the lower of two
caps (rules in [PROGRESS-NOTES.md](PROGRESS-NOTES.md)): what has actually been measured, and how much of Nessus's
breadth in that area Babylon covers. Re-scored strictly on 2026-12-11 (69% → 49%): the old scores mostly asked "is
what we built verified?" and hardly "how much of Nessus does it cover?", and they counted our own lab manifest as an
independent oracle. The README bar is generated
from this table by `scripts/progress.py`; do not edit the bar by hand.

| Area | Weight | Done % | Why this score |
|---|---|---|---|
| Discovery and fingerprinting (Nmap, services, TLS) | 10 | 75 | Nmap does the work, and Nessus's discovery is not broader, so breadth is not the limit. Verified on the lab and in the lab gate; UDP run as root on the lab network and agreeing with nmap by hand (#56). Capped at 75: the lab manifest is our own, not an independent oracle, and no real network has been scanned |
| Unauthenticated detection (Nuclei, native checks, packs, CPE matching) | 20 | 40 | 115 own checks, of which 74 have fired on real software (`babylon checks proof`, 2026-12-12), including Nmap's safe vulnerability scripts (Heartbleed, CCS, MS15-034), plus community Nuclei templates and NVD version matching (broad, but banner-based). Nessus has well over 100,000 remote plugins: breadth is the gap. Independent evidence: Vulhub 13/15; version-match precision measured on 7 products. Lab recall 94/94 is against our own manifest |
| Credentialed Linux audit (SSH, OSV, hardening) | 15 | 70 | Installed packages vs distro advisories, checked against each distro's own tooling on containers (Ubuntu, Debian, Alpine, Alma/Rocky, four holdout images), plus container images (#147). Never run across real servers; no SUSE, Amazon Linux, Oracle Linux or RHEL proper; no third-party application checks beyond lockfiles (Nessus also checks Java, browsers and the like) |
| Credentialed Windows and macOS | 10 | 30 | Windows has never run on a real host (fakes only), and Windows patch auditing is a large part of why people buy Nessus; no third-party Windows application checks. macOS run on one real Mac (patch level and 9 settings, cross-checked by hand) |
| Compliance and hardening reports | 8 | 35 | About 120 Linux hardening rules (30 in Go, 91 in our own rule packs), 35 database rules, 15 Windows settings, Cisco rules; per-control reports for NIST, PCI and ISO from our own mapping, verified on lab containers. NIST SP 800-53 base controls with a check: 39 of 300. Nessus ships hundreds of CIS and DISA audit files across operating systems, databases, network gear and cloud |
| Reporting and export | 8 | 70 | MD, JSON, CSV, HTML, PDF, SARIF (validated against the official schema), .nessus export and import, GitHub issues. The .nessus files are not checked against Tenable's own tools (we have none); no emailed reports; no Jira |
| Operations (web UI, schedules, triage, assets, trends, notify) | 8 | 50 | Local, single-user web UI with schedules, triage, assets, trends and notifications, used on the lab. Nessus (and Tenable.sc) add users and roles, a credential store, remote scanners and agents; credentials in the UI are refused here on purpose |
| Databases and network devices | 6 | 40 | PostgreSQL, MySQL, MongoDB, SQL Server (Linux only) and Oracle verified on lab containers. Network devices: Cisco on sample files only; Juniper, Fortinet, Palo Alto and the rest not built. Nessus covers dozens of vendors |
| Vendor advisories (CSAF) | 4 | 15 | Vendor CNA version ranges used; CSAF ingestion not started |
| Proof, scale and CI | 11 | 45 | Lab gate green on GitHub, gosec, govulncheck, staticcheck, fuzzing, Windows tests, engine-level scale test to 20,000 hosts. No real-network run and no real-host matrix: everything is lab containers plus one Mac |

<!-- progress:total -->
**Total: 49%**
<!-- progress:total-end -->
