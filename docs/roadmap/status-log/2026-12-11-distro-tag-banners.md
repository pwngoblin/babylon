# Distro-tagged Apache/nginx banners answered from the release's advisories (#72, 2026-12-11)

Apache and nginx on Debian/Ubuntu say which distribution built them ("Apache/2.4.52 (Ubuntu)", Nmap extra info
"(Ubuntu)"/"Ubuntu") but not the package revision. The OpenSSH case (exact build in the banner) was done earlier; this is
the rest of #72 for the two web servers.

**How:** `internal/scan/distrotag.go`. The release is found from the OSV data itself: a release whose apache2/nginx fixes
include a stable update (`debNuM`, `ubuntuX.Y`) of exactly this upstream version, else a release whose fixes step past
this version in a stable update and whose last earlier fix was not a stable update (it shipped the version and moved on).
Per CVE, the worst verdict over the candidate releases:
- fixed in a later upstream version: every build is affected; firm, one finding per CVE, remediation names the package version;
- fixed in a revision of this upstream version: depends on the hidden revision; all such CVEs become **one** tentative
  finding naming the package version that closes them;
- fixed earlier, not listed, or never fixed: not reported (the credentialed audit also skips unfixed advisories).
No candidate release, no tag, another product: upstream matching runs as before. Web technology detection no longer
re-matches a tagged Apache/nginx by upstream version.

**Measured** (lab containers `web-ubuntu`, `web-debian`, `web-debian-old`, credentialed scan of the same container as the
oracle):

| Target | Before (unauth) | After (unauth) | Credentialed |
|---|---|---|---|
| Ubuntu 22.04, current apache2 2.4.52-1ubuntu4.29 + nginx 1.18.0-6ubuntu14.24 | 84 + 6 tentative per-CVE findings | 2 tentative grouped findings (90 apache2 + 42 nginx CVEs from Ubuntu's data, "check apache2 >= 2.4.52-1ubuntu4.27") | 0 |
| Debian 12 snapshot 2023-09-04, apache2 2.4.57-2 | 72 tentative, 68 confirmed | 72 firm, 72 confirmed, 0 extra | 72 |
| Debian 12 current | Apache 2.4.72: 0; nginx (no tag): 2 tentative | unchanged | 0 |

**Limits:** Debian's nginx banner has no tag, so it still gets upstream matching (2 tentative, and 29 CVEs the credentialed
scan finds are invisible to it). Other products with a tag (Postfix, Dovecot) give no version; PHP, MySQL and MariaDB put
the full package revision in their version string and could use the exact-build path like OpenSSH: not done. The grouped
finding carries the highest CVSS of its CVEs, so a patched host still shows one "critical" tentative finding per server
under `--accuracy normal`. Score unchanged (64): this is lab-verified on three containers, below the evidence a raise needs.
