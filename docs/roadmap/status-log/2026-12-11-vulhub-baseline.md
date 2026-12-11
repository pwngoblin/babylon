## Vulhub baseline: 13 of 15 documented vulnerabilities found, 0 false positives on them (2026-12-11)
**What.** `deploy/baseline`: ten Vulhub environments (MIT, commit `9b90d4276f84`), each a documented vulnerability on a pinned version, written up by people unrelated to Babylon. `manifest.yaml` lists 15 expectations taken from those write-ups before any scan (10 CVEs, 5 of them KEV; open Redis and Elasticsearch; a guest-writable Samba share; Tomcat PUT; the JVM debug port Vulhub publishes), plus two vendor facts marked as such. It measures, it does not gate (`min_recall: 0`). Run: `babylon lab run --manifest deploy/baseline/manifest.yaml`.

| Run | Found | What changed |
|---|---|---|
| first scan (108) | 12/15 | |
| Samba version from smb-os-discovery (110) | 13/15 | SambaCry found |
| final, all fixes (112) | **13/15** | finding text now from the scan that saw it |

Found: Redis without auth, OpenSSH CVE-2018-15473, SambaCry CVE-2017-7494, the guest-writable share, nginx CVE-2017-7529, Tomcat CVE-2017-12617, ActiveMQ CVE-2023-46604 (KEV), the JDWP port, Grafana CVE-2021-43798 (KEV, confirmed by Nuclei), Elasticsearch CVE-2015-1427, open API and end of life, Jenkins CVE-2018-1000861 (KEV).

**Fixed (with tests).**
- *Samba version.* Nmap's service probe says only "3.X - 4.X", which matching rightly refuses; `smb-os-discovery` reads Samba's own "Samba 4.6.3". The parser and the rescue pass now pin the version from it (bare upstream versions only: "4.9.5-Debian" carries backports and stays unmatched). The rescue pass now also retries `smb-os-discovery`.
- *Stale finding text.* A finding row keeps the text of the first scan that saw it; only package findings had per-scan snapshots. MySQL 5.5.23 CVEs were titled "MariaDB 5.5.5-10.5.29" and SambaCry "Samba smbd 4", text from earlier lab scans of other servers on the same ports, which made 200 matches look inconsistent in the precision check. Version findings from every engine now keep their own scan's text.
- *SMB guest check.* Any error was read as "login refused", including a timeout. A server that does not answer is now retried once and then reported as the check's error state ("guest access not determined"), never as a clean host.

**Not fixed, filed.** MySQL 5.5.23 / CVE-2012-2122: NVD lists affected versions one by one and stops at 5.5.21, while the description says "before 5.5.24" (#152). Tomcat PUT: a stock Tomcat 8.5.19 advertises PUT in `Allow` just like the vulnerable one, so only a write would tell, which is out of bounds; the Allow-based check is a false-positive risk on Tomcat (#153). Jenkins CVEs are reported twice, on 8080 and the agent port 50000 (#154).

**Beyond the 15.** 206 further high/critical findings, all version matches on the seven old products. The description oracle (`precision.py`) agrees with 995 of the 1,010 matches it can judge (98.5%).

**Observed on the targets.** MySQL 5.5 blocks the scanner's address after one scan (`max_connect_errors` 10: "Host is blocked because of many connection errors"); restart it between runs. The emulated Samba 4.6.3 stopped granting guest sessions after three scans until restarted (scan 111 missed the share; the server itself refused the login).
