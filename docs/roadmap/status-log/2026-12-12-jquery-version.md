# 2026-12-12 — Outdated jQuery on web entry pages

**What:** the `http-page` probe (with `--allow-active`) now also reads which jQuery the entry page loads and reports
"jQuery X < Y Multiple Cross-Site Scripting Vulnerabilities" (medium, version-based, firm) with the jQuery core CVEs
the version is inside of. This is Nessus's most frequent web-page finding ("JQuery 1.2 < 3.5.0 Multiple XSS").

**Version sources, in order:** a versioned file name (`jquery-1.12.4.min.js`), a CDN path (`/jquery/1.12.4/…`,
`jquery@3.4.1/dist/…`), WordPress's `jquery.min.js?ver=3.7.1`, a `jQuery v…` banner inlined in the page. Only when the
page loads an unversioned `jquery(.min).js` from the same scheme/host/port is that file fetched (one GET, first 4 KB)
for its banner; CDN and other-host files are never requested. jquery-ui/-migrate/.validate versions never count.

**Advisories (NVD ranges):** CVE-2011-4969 (<1.6.3), CVE-2012-6708 (<1.9.0), CVE-2015-9251 (<3.0.0), CVE-2019-11358
(<3.4.0), CVE-2020-11022 (1.2–<3.5.0), CVE-2020-11023 (1.0.3–<3.5.0, in CISA KEV). Kept in Go next to the check
because native checks cannot hand a CPE to the CPE stage (they only return findings); the list is closed (jQuery core
has had no CVE since 3.5.0).

**Evidence:** unit tests for every reference form and for jquery-ui/-migrate/plugin `ver=` non-matches; advisory
range edges (1.1 is before CVE-2020-11022's 1.2); httptest servers prove the versioned case sends no extra request
and the unversioned case exactly one same-service GET. Not run against a live site here (lab not started unattended;
no lab service is known to ship old jQuery).

Progress scores: unchanged.
