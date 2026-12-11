## Packs: `when.unless`; BBL-HTTP-0022 no longer judges Tomcat (2026-12-11, #153)
**Why.** On the Vulhub baseline, the CVE-2017-12615 Tomcat 8.5.19 (default servlet `readonly=false`) and the stock `vulhub/tomcat:8.5.19` image (readonly by default) both answered OPTIONS on a static path with `Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS`. Tomcat's `Allow` does not say whether PUT would succeed. BBL-HTTP-0022 reads only that header, so it would report a writable server on any Tomcat whose `/` is static. No scan has done so yet: on both Tomcats `/` is a JSP or missing, which answers 405 or 404. The change is preventive.

**What.**
- `when.unless` in check packs: passive conditions (`product`, `banner`, `cpe`, ...). A service that matches any of them is not probed. When every in-scope service is excluded, the check is recorded as skipped with that reason, never as passed. The fixture runner keeps `unless`, and a probe test may state the mock's product.
- BBL-HTTP-0022: `unless: product ~ tomcat|coyote`, with a YAML test showing a Tomcat that lists PUT stays silent. Tomcat's PUT CVEs (CVE-2017-12615/12617) still come from version matching.
- Lab manifest: forbidden `tomcat-allow-put` on the stock Tomcat (18084).
- Baseline manifest: `tomcat-put-enabled` stays as ground truth, noted as not detectable without a write. Baseline recall stays 14/15 by design.
