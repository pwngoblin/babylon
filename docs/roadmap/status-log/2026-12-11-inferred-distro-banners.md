# Untagged Apache/nginx answered from the host's distribution (#72, 2026-12-11)

**Gap:** Debian's nginx banner is a bare `nginx/1.22.1`, so it fell back to upstream-version matching: on the
Debian 12 lab containers that gave 2 tentative CVEs, both for a 2023 snapshot whose credentialed audit finds 31.

**What:** when another service on the same host names the distribution (an SSH banner such as `OpenSSH 9.2p1
Debian 2`, or a tagged Apache), an untagged Apache or nginx goes through the distribution-tag path of #162 with that
distribution. Stricter than a tagged banner, because the package origin is inferred:
- only a release that ships **exactly** this upstream version as a stable update qualifies (no span rule);
- two services naming different distributions, or evidence on another host, disable it;
- titles say "(Debian package, inferred)", and the evidence names the service it came from and says a source build or
  another repository would make the result wrong.
Web detection no longer adds upstream CPE guesses for a server answered this way.

**Two fixes found while measuring**
- A CVE fixed in a package revision uploaded *before* the release (`1.22.1-1`; Debian 12 shipped `1.22.1-9`) was
  grouped as "fixed in a later package update". A fix that is not a stable update (`+debNNuN`, `ubuntuX.Y`) predates
  the release, so no build the release shipped has the flaw: now not affected. Tagged Apache stays exactly at the
  oracle's 72 on the snapshot container.
- A finding's CVE list was insert-only, so a grouped finding (one fingerprint, many CVEs) kept CVEs that newer data or
  a corrected matcher no longer reports. The first report of a finding in a scan now replaces the list (as #136 did
  for severity and confidence); reports within one scan add up.

**Measured** (unauthenticated scan vs credentialed scan of the same container, Debian 12):
| Container | Server | Before (main) | After | Credentialed oracle |
|---|---|---|---|---|
| Debian 12, 2023 snapshot (nginx 1.22.1-9) | nginx, no tag | 2 tentative CVEs (2 of 31) | 1 grouped tentative finding naming 31 CVEs, exactly the oracle's | 31 |
| Debian 12, current (nginx 1.22.1-9+deb12u12) | nginx, no tag | 2 tentative CVEs | 1 grouped tentative finding ("patch level unknown") | 0 |
| Debian 12, 2023 snapshot | Apache "(Debian)" | 72 firm | 72 firm (unchanged after the pre-release-fix rule) | 72 |

On the current container the grouped finding is still a false alarm, but one honest "check your patch level" item
instead of two CVE claims; only a credentialed scan can see the revision (the same holds for tagged Ubuntu banners).

**Score:** unchanged (Unauthenticated detection's limit is breadth, not this).
