# Progress toward a Nessus-class scanner

This is Babylon's own estimate, not a benchmark. Each area has a weight (how much of Nessus's value it is) and a score
capped by what has actually been measured (rules in [PROGRESS-NOTES.md](PROGRESS-NOTES.md)). The README bar is generated
from this table by `scripts/progress.py`; do not edit the bar by hand.

| Area | Weight | Done % | Why this score |
|---|---|---|---|
| Discovery and fingerprinting (Nmap, services, TLS) | 10 | 90 | Lab-verified; runs in the lab gate. UDP stage run as root on the lab network: all 4 UDP services, no extras, agrees with nmap by hand. Real-network matrix still missing |
| Unauthenticated detection (Nuclei, native checks, packs, CPE matching) | 20 | 64 | Lab recall 58/58 with Nuclei fully run, 0 forbidden; 48 of 107 checks have fired on real lab software (was 23), 24 ran but never fired, 35 never ran; 1.4% of version matches undecided. Vulhub baseline (independent ground truth) 13/15; match precision measured on 7 more products (Tomcat, MySQL, Jenkins, ActiveMQ, Elasticsearch above 85% decided). 107 checks vs Nessus's huge plugin count |
| Credentialed Linux audit (SSH, OSV, hardening) | 15 | 90 | Four distro families checked against their own advisory oracles (Ubuntu, Debian, Alpine, Alma). Same-family oracle only. Opt-in container image audit (dpkg, distroless, apk) verified on a Docker 29 lab host |
| Credentialed Windows and macOS | 10 | 45 | macOS audit run on one real Mac (patch level and settings cross-checked by hand); Windows is tested against fakes only and has never run for real |
| Compliance and hardening reports | 8 | 72 | Per-control report for NIST, PCI, ISO (our own mapping); 91 built-in Linux hardening rules in our own words (sysctl, sshd, login.defs, pwquality, services enabled at boot, mount options, PAM), verdicts matched root-read values on lab containers (54/54, 7/7 PAM and mounts, 20/20 units on a systemd host); NIST base controls with a check 39/300 (13%). Still far from CIS/STIG depth (no auditd rule content, file-permission rules beyond the Go ones, or RHEL-specific packs) |
| Reporting and export | 8 | 85 | MD, JSON, CSV, HTML, PDF, .nessus export and import, SARIF (validated against the official schema). No email, no tracker integrations |
| Operations (web UI, schedules, triage, assets, trends, notify) | 8 | 75 | Built and used; credentials in the UI refused on purpose |
| Databases and network devices | 6 | 60 | PostgreSQL, MySQL, MongoDB, SQL Server and Oracle verified on real servers (lab containers; SQL Server on Linux only); Cisco on sample files; other network vendors not built |
| Vendor advisories (CSAF) | 4 | 15 | Vendor CNA ranges done; CSAF ingestion not started |
| Proof, scale and CI | 11 | 63 | Lab gate green on GitHub (15 min with the feed cache), gosec, fuzzing, engine-level scale test to 20,000 hosts, Windows job blocking (pipeline tests still skipped there). No real-host matrix |

<!-- progress:total -->
**Total: 69%**
<!-- progress:total-end -->
