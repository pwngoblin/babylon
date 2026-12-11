## Precision on seven more products, from the Vulhub baseline (2026-12-11, #77)
**What.** The description oracle (`deploy/lab/oracle/precision.py`) is now measured on the baseline scan (113). Vulhub's servers add seven products the lab never had. Decided share = matches the description can judge / all matches.

| Product (version) | Matches | Decided | Decided share | Agree |
|---|---|---|---|---|
| MySQL 5.5.23 | 494 | 487 | 98.6% | 99% (6 inconsistent: bundled OpenSSL, wolfSSL, libpng, SQLite CVEs NVD lists against MySQL) |
| Jenkins 2.138 | 147 | 144 | 98.0% | 99% (2: bundled Jetty and XStream CVEs) |
| Tomcat 8.5.19 | 81 | 79 | 97.5% | 100% |
| ActiveMQ 5.17.3 | 27 | 25 | 92.6% | 100% |
| Elasticsearch 1.4.2 | 14 | 12 | 85.7% | 100% |
| Samba 4.6.3 | 73 | 31 | 42.5% | 100% |
| Grafana 8.2.6 | 42 | 18 | 42.9% | 100% |

Five products are above 85% decided, which is #77's bar. Samba and Grafana stay low because their CVE texts often state no versions ("A flaw was found in Samba's ..."); hand verdicts would be the next step there.

**Oracle fixes** (each pinned by a new `--self-test`, run in CI):
- `4.x.x before 4.9.17` was not read as a branch phrase, so three Samba matches were called inconsistent.
- Lowercase product names between keyword and version ("in samba 4.0.0 before samba 4.9.15") and a capitalised "In versions 5.3 until 9.0.3".
- Open-ended phrasing ("from 4.0.0 onwards", "and later").
- A list of fixed versions ("prior to versions 7.5.16 and 8.5.3") now treats a branch it does not name as unfixed when the version is below the highest fix (Grafana 8.2.6).
- A version that is itself the fixed bound ("before 4.9.17" against 4.9.17) is inconsistent, not "mentioned".

On the baseline: inconsistent 15 → 11, undecided 97 → 93. All remaining inconsistencies are bundled-library CVEs that NVD lists against the product. On the lab scan (107): unchanged (1 inconsistent, 13 undecided), so the CI gate is not loosened.

**Score.** Unauthenticated detection 63 → 64: an independent ground truth and the precision oracle now cover seven more products.
