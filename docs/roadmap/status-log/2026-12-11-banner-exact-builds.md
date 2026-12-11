# MySQL, MariaDB and PHP banners answered from the distribution's advisories (#72, 2026-12-11)

Follow-up to the Apache/nginx distribution-tag work (same day). Some servers put the whole Debian/Ubuntu package build
in their version string; that is the installed package version, so the distribution's advisories answer each CVE exactly,
through the same `audit.MatchPackages` the credentialed audit uses (`internal/scan/exactbuild.go`):
- MySQL handshake on Ubuntu, `8.0.46-0ubuntu0.22.04.6`: source `mysql-8.0`, release in the string.
- MariaDB handshake, `10.11.19-MariaDB-0+deb12u1` or `10.11.3-MariaDB-1`: source `mariadb` (`mariadb-10.x` on Ubuntu
  before 24.04); with no release in the revision, the release is read from the OSV data as for Apache. The epoch the
  banner leaves out is taken from the distribution's own versions. Builds from MariaDB's own repository (`+maria~`) are
  left to upstream matching.
- PHP on Ubuntu, `X-Powered-By: PHP/8.1.2-1ubuntu2.29`: read from Nmap's `http-headers` script, newly allow-listed
  (nmap categories discovery,safe; one HEAD /). Debian's PHP sends no revision; behind a Debian/Ubuntu-tagged Apache or
  nginx it gets the distribution-tag verdict for `php8.x` (firm / one grouped tentative / dropped).

Also fixed in the Apache/nginx release detection: one Debian 13 mariadb record lacks its epoch (`11.8.6-0+deb13u1`), which
sorted it first and made Debian 13 a candidate release; fixes are now ordered without epochs.

**Measured** (lab containers `web-ubuntu`, `web-debian`, `web-debian-old`; oracle = credentialed scan of the same container):

| Target | Before (unauth) | After (unauth) | Credentialed |
|---|---|---|---|
| Ubuntu 22.04 current: MySQL 8.0.46-0ubuntu0.22.04.6 | 62 tentative | 0 | 0 |
| Ubuntu 22.04 current: PHP 8.1.2-1ubuntu2.29 | 80 tentative | 0 | 0 |
| Debian 12 current: PHP 8.2.36 (no revision) | 54 tentative | 1 grouped tentative (12 CVEs) | 0 |
| Debian 12 2023 snapshot: PHP 8.2.7 | 69 tentative, 59 right, 3 missed | 62 firm, all right + 1 grouped | 62 |
| Debian 12 2023 snapshot: MariaDB 10.11.3-1 | 23 tentative, 8 right, 11 missed | 19 firm, all right | 19 |

**Limits:** a MySQL/MariaDB server only sends its version to hosts it lets connect (otherwise Nmap sees "unauthorized"
and nothing changes). Oracle's own MySQL builds and Rocky/Alma/Alpine packages carry no distribution build. Debian's nginx
banner still has no tag. Score unchanged (64).
