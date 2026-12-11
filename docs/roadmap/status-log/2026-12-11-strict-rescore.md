# Strict re-score of the Nessus-replacement estimate (2026-12-11)

Asked by the user: be very strict about how far Babylon is from replacing Nessus. Total 69% → 49%. Weights unchanged.

**Why the old numbers were too high:** the ceilings only asked whether what was built had been verified, so a narrow
but verified area could reach 90 (Credentialed Linux, Discovery). Our own lab manifest was treated as an independent
oracle, and lab containers counted toward "real server" evidence.

**New rule (PROGRESS-NOTES.md):** a score is the lower of the evidence ceiling and Babylon's share of Nessus's breadth
in that area. Our own manifest stays under 75; containers are not real hosts.

| Area | Old | New | Main reason |
|---|---|---|---|
| Discovery | 90 | 75 | own manifest, no real network |
| Unauthenticated detection | 64 | 40 | ~100 own checks (48 ever fired for real) vs 100,000+ Nessus plugins |
| Credentialed Linux | 90 | 70 | containers only; no SUSE/Amazon/Oracle/RHEL proper; no third-party apps |
| Windows and macOS | 45 | 30 | Windows never run on a real host |
| Compliance | 65 (72 in #170) | 35 | own rules, 39/300 NIST controls vs Nessus's CIS/DISA audit files |
| Reporting | 85 | 70 | .nessus not checked against Tenable tools; no email/Jira |
| Operations | 75 | 50 | single user, no roles, credential store, scanners or agents |
| Databases and network devices | 60 | 40 | network devices: Cisco samples only |
| CSAF | 15 | 15 | unchanged |
| Proof, scale and CI | 63 | 45 | no real-network run, no real-host matrix |

This includes the work in #166–#170 (merged into this branch so the numbers describe v0.1.2).
