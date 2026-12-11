## Checks proven on real software: 23 to 47 of 107 (2026-12-11, #75)
Counts from `babylon checks proof` over the stored lab scans (25 scans, the last one today's full run: recall 58/58, 0 forbidden, Nuclei completed).

| | before (2026-12-09) | after |
|---|---|---|
| detected on real software | 23 | **47** |
| ran, never fired (quiet) | 35 | 25 |
| never ran (no such service in the lab) | 49 | 35 |

- **Added to the lab** (each misconfiguration checked by hand before the scan): Apache with server-status, server-info and WebDAV; nginx with stub_status and Basic auth on plain HTTP; Prometheus, Alertmanager and node_exporter; etcd; CouchDB 2.3 without an admin; Traefik `api.insecure`; Grafana anonymous; a Nomad server without ACLs; xinetd echo, daytime, chargen and telnet; a JDK with the RMI registry and JDWP. 19 manifest expectations. The Docker registry check is left out (it needs port 5000, which macOS AirPlay holds).
- **Detection gaps the real software found, all fixed with tests:**
  - BBL-TCP-0005 missed xinetd's daytime answer, which has no weekday (`11 DEC 2026 10:16:37 UTC`).
  - Pack checks over HTTP missed Traefik's open API: the entrypoint answers TLS and plain HTTP on one port, Nmap reports TLS, and the check asked only over HTTPS. They now fall back to plain HTTP.
  - Nuclei: `akamai-s3-cache-poisoning` sends 102 malformed requests that CouchDB never answers. Isolating it in a 100-template batch takes about eight halvings; the 5-minute stall budget and the four-stalls-in-a-row rule both ended the job first, and every later template was dropped (the scan was "partial" and 9 Nuclei expectations went unmeasured). The budget now fits a full bisection and resets once a culprit is found; "the tool is broken" now means four templates in a row stalling alone. The test that reproduces it failed on the old code. Whether cache-poisoning templates should run at all is #150.
- **Memory.** With all 50 containers the 7.7 GB Docker VM killed Juice Shop mid-scan (one lab miss). Oracle and SQL Server, used only by the database live tests, are now in the `audit` compose profile, so `babylon lab up` leaves them off.
- **Detected:** BBL-EOL-0006 BBL-HTTP-0001 BBL-HTTP-0002 BBL-HTTP-0003 BBL-HTTP-0014 BBL-HTTP-0017 BBL-HTTP-0020 BBL-HTTP-0021 BBL-HTTP-0022 BBL-HTTP-0025 BBL-HTTP-0029 BBL-TCP-0002 BBL-TCP-0003 BBL-TCP-0004 BBL-TCP-0005 BBL-TCP-0007 BBL-TCP-0008 BBL-TCP-0009 BBL-TCP-0010 BBL-TCP-0011 BBL-TCP-0012 BBL-TCP-0013 amqp-anonymous cassandra-unauth consul-api-open couchdb-open dns-zone-transfer epmd-exposed etcd-open http-hsts-missing http-trace ike-aggressive-psk ldap-anonymous memcached-open mongodb-open mqtt-anonymous mysql-probe postgres-tls-probe prometheus-open redis-unauth rsync-modules-open smb-guest-access smb-signing snmp-public-probe ssh-weak-algorithms telnet-service zookeeper-open 
- **Quiet (ran, never fired):** BBL-EOL-0001 BBL-EOL-0003 BBL-EOL-0005 BBL-HTTP-0004 BBL-HTTP-0007 BBL-HTTP-0008 BBL-HTTP-0009 BBL-HTTP-0012 BBL-HTTP-0013 BBL-HTTP-0015 BBL-HTTP-0016 BBL-HTTP-0018 BBL-HTTP-0019 BBL-HTTP-0023 BBL-HTTP-0024 BBL-HTTP-0026 BBL-HTTP-0027 BBL-HTTP-0028 BBL-TCP-0001 ipmi-cipher-zero ntp-mode6 smbv1 tftp-open tls-probe tls-weakness 
- **Never ran:** BBL-EOL-0002 BBL-EOL-0004 BBL-EOL-0007 BBL-EOL-0008 BBL-RSVC-0001 BBL-TCP-0006 BBL-UDP-0001 BBL-UDP-0002 BBL-UDP-0003 BBL-UDP-0004 BBL-UDP-0005 BBL-UDP-0006 BBL-UDP-0007 device-type dns-recursion docker-api-open docker-registry-open elasticsearch-open ftp-anon jupyter-open k8s-api-anonymous kibana-open kubelet-api-open kubelet-ro-open nfs-exports printer-raw-port rdp-security-layer smb-ms17-010 snmp-public solr-admin-open vnc-no-auth windows-eol winrm-http x11-open yarn-rm-open 
- `PROGRESS.md`: unauthenticated detection 60 to 63 (total 69%).
