# Progress toward a Nessus-class scanner

This is Babylon's own estimate, not a benchmark. Each area has a weight (how much of Nessus's value it is) and a score
capped by what has actually been measured (rules in [PROGRESS-NOTES.md](PROGRESS-NOTES.md)). The README bar is generated
from this table by `scripts/progress.py`; do not edit the bar by hand.

| Area | Weight | Done % | Why this score |
|---|---|---|---|
| Discovery and fingerprinting (Nmap, services, TLS) | 10 | 90 | Lab-verified; runs in the lab gate. Real-network matrix still missing |
| Unauthenticated detection (Nuclei, native checks, packs, CPE matching) | 20 | 65 | Lab recall 1.0; 428/428 decidable matches correct. 101 checks vs Nessus's huge plugin count; Nuclei stalls on some machines |
| Credentialed Linux audit (SSH, OSV, hardening) | 15 | 90 | Four distro families checked against their own advisory oracles (Ubuntu, Debian, Alpine, Alma). Same-family oracle only |
| Credentialed Windows and macOS | 10 | 40 | Built, tested against fakes and mocks only; Windows never run for real |
| Compliance and hardening reports | 8 | 65 | Per-control report for NIST, PCI, ISO (our own mapping); no CIS/STIG-depth content |
| Reporting and export | 8 | 80 | MD, JSON, CSV, HTML, PDF, .nessus export. No SARIF, no .nessus import, no email |
| Operations (web UI, schedules, triage, assets, trends, notify) | 8 | 75 | Built and used; credentials in the UI refused on purpose |
| Databases and network devices | 6 | 45 | PostgreSQL and MySQL verified on real servers; Cisco on sample files; other vendors and engines not built |
| Vendor advisories (CSAF) | 4 | 15 | Vendor CNA ranges done; CSAF ingestion not started |
| Proof, scale and CI | 11 | 60 | Lab gate green on GitHub, gosec, fuzzing, synthetic 5,000-host test. No real-host matrix; Windows CI non-blocking |

<!-- progress:total -->
**Total: 67%**
<!-- progress:total-end -->
