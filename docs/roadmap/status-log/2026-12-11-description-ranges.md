## Matching: NVD exact-version lists that stop short are filled from the CVE description (2026-12-11, #152)
**Why.** The Vulhub baseline's MySQL 5.5.23 was read correctly, but CVE-2012-2122 was not reported. NVD lists the affected Oracle MySQL versions one by one, and the 5.5 list stops at 5.5.21. The description says "5.5.x before 5.5.24", and Vulhub demonstrates the bypass on 5.5.23.

**What.** This runs last, and only for CVEs that no other source matched. A version is reported when:
1. every NVD row for the CVE and product is an exact version, with no ranges;
2. NVD lists at least one version of the scanned branch, and the scanned version is above all of them;
3. the part of the description that names this product bounds that branch ("5.5.x before 5.5.24", or "through").

Another product's clause in the same sentence never applies: MariaDB's "5.5.x before 5.5.23" does not reach MySQL, nor the reverse. The hit is `tentative`, and its evidence says "Affected range from the CVE description" and where NVD's list stops.

**Measured.**
- Over every versioned service in the stored scans (41 distinct): exactly one new hit, MySQL 5.5.23 / CVE-2012-2122. No other match changed.
- Baseline scan 113: **14 of 15** (was 13), 0 forbidden. The remaining miss is Tomcat PUT (#153).

Not counted in the progress table: one more CVE does not move the unauthenticated row.
