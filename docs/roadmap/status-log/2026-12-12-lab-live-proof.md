# 2026-12-12 — Live proof for the morning's checks (#185, #186, #187)

Two lab services added, and targeted scans run against the lab (scratch data directory, the user's DB untouched):

| Check | Service | Live result |
|---|---|---|
| nse-vulns: Heartbleed | `heartbleed` (OpenSSL 1.0.1f `s_server`, built from the official archive, SHA-256 checked), 14445 | found, confirmed, CVE-2014-0160 |
| nse-vulns: CCS injection | same | found, CVE-2014-0224 (1.0.1f < 1.0.1h: correct) |
| TLS export suites (FREAK) | same | found, CVE-2015-0204: first live proof (weak-tls's 1.0.1t has no export suites) |
| http-page jQuery | `old-jquery` (nginx page loading unversioned `js/jquery.min.js` with a 1.12.4 banner stub), 18087 | "jQuery 1.12.4 < 3.5.0 …", 4 CVEs, version read by the single same-service GET |
| http-cookie-flags | DVWA, 18083 | "Session Cookies Not Marked HttpOnly" |
| http-internal-ip | Solr, 8983 | "Internal IP Disclosure" (172.19.0.10) |

Manifest gains `heartbleed`, `heartbleed-ccs`, `heartbleed-freak`, `old-jquery` (the #186 entries were added in #186);
scan ports include 14445 and 18087. Building OpenSSL 1.0.1 needs a serial `make` (`make depend && make`; `-j4` fails).

Not yet re-run: the full `babylon lab run` (about 70 services; elasticsearch-6 and juice-shop are OOM-prone).

Progress scores: unchanged (our own lab is not an independent oracle).
