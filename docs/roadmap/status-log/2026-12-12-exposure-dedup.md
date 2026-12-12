# 2026-12-12 — Review of lab run 6's unreviewed findings; exposed-API duplicates merged

Lab run 6 left 57 high/critical findings that are neither expected nor forbidden. Reviewed:

| Group | Count | Verdict |
|---|---|---|
| Tomcat 8.5.50 CVEs (version) | 34 | true by NVD ranges (8.5 is end of life and old); e.g. CVE-2023-44487: Tomcat 8.5.0–8.5.93 |
| OpenSSH 1:8.2p1-4ubuntu0.13 CVEs (Ubuntu package via #72) | 6 | true per Ubuntu advisory data for the old container package (not re-derived by hand) |
| Grafana 11.3.1 CVEs | 5 | true by NVD ranges |
| Solr 8.11.4: CVE-2023-44487, CVE-2026-22022/22444 | 3 | by NVD data: NVD lists Solr < 9.4.0 for the HTTP/2 rapid reset (Solr ships Jetty) |
| Elasticsearch 6.8.23: CVE-2023-31418 | 1 | true (< 7.17.12) |
| Elasticsearch 6.8.23: CVE-2023-46674 | 1 | **false positive from NVD data**: the CVE is elasticsearch-hadoop's (Hadoop/Spark configuration deserialization), but NVD's CPE says elastic:elasticsearch < 7.17.11. Fixing it needs the CNA's affected product names kept in the feed (not stored today); recorded, not fixed |
| Exposure findings (Grafana, Docker, Jupyter ×2, Prometheus, Alertmanager) and POODLE on 14445 | 7 | true; **the exposure ones were duplicates** of Babylon's own checks |

**Duplicates fixed:** the same exposed API was one finding from Babylon's check (or pack rule) and one from a Nuclei
template, on eight services. correlate's canonical keys now merge docker-api-open/exposed-dockerd,
kibana-open/exposed-kibana, consul-api-open/hashicorp-consul-unauth, jupyter-open/unauth-jupyter-lab/
jupyter-notebooks-exposed, prometheus-open/prometheus-unauth, BBL-HTTP-0025/grafana-unauth-access,
BBL-HTTP-0014/exposed-nomad, BBL-HTTP-0029/unauthenticated-alert-manager (every Nuclei ID checked against the local
templates). A merged non-CVE finding takes the native check's text, whichever engine ran first, so its name no longer
depends on stage order and the lab manifest's titles keep matching.

**Live:** targeted scan of the eight ports: each is one finding "[native+nuclei]" with Babylon's title.
"Prometheus Metrics - Detect" on Jupyter and Alertmanager stays separate (a different issue: /metrics readable).

Progress scores: unchanged.
