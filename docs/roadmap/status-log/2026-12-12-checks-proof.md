# 2026-12-12 — Checks proven on real software: 47 of 107 → 74 of 115

`babylon checks proof` over the 40 stored lab scans (the last: lab run 6, 94/94, and the targeted lab scans of the day).

| | 2026-12-11 | now |
|---|---|---|
| own checks (Go + pack) | 107 | **115** |
| detected on real software | 47 | **74** |
| ran, never fired (quiet) | 25 | 24 |
| never ran (nothing in the lab for them) | 35 | 17 |

- **Detected:** BBL-EOL-0003 BBL-EOL-0004 BBL-EOL-0006 BBL-EOL-0007 BBL-HTTP-0001 BBL-HTTP-0002 BBL-HTTP-0003 BBL-HTTP-0008 BBL-HTTP-0014 BBL-HTTP-0017 BBL-HTTP-0020 BBL-HTTP-0021 BBL-HTTP-0022 BBL-HTTP-0025 BBL-HTTP-0026 BBL-HTTP-0029 BBL-RSVC-0001 BBL-RSVC-0002 BBL-TCP-0002 BBL-TCP-0003 BBL-TCP-0004 BBL-TCP-0005 BBL-TCP-0006 BBL-TCP-0007 BBL-TCP-0008 BBL-TCP-0009 BBL-TCP-0010 BBL-TCP-0011 BBL-TCP-0012 BBL-TCP-0013 BBL-UDP-0002 BBL-UDP-0003 BBL-UDP-0004 amqp-anonymous cassandra-unauth consul-api-open couchdb-open dns-zone-transfer docker-api-open elasticsearch-open epmd-exposed etcd-open http-cookie-flags http-hsts-missing http-internal-ip http-page http-trace ike-aggressive-psk jupyter-open kibana-open ldap-anonymous memcached-open mongodb-open mqtt-anonymous mysql-probe nse-vulns postgres-tls-probe prometheus-open redis-unauth rsync-modules-open smb-guest-access smb-signing smbv1 snmp-public-probe solr-admin-open ssh-rsa-hostkey-probe ssh-weak-algorithms telnet-service tls-probe tls-trust tls-weakness vnc-no-auth x11-open zookeeper-open 
- **Quiet:** BBL-EOL-0001 BBL-EOL-0005 BBL-HTTP-0004 BBL-HTTP-0007 BBL-HTTP-0009 BBL-HTTP-0012 BBL-HTTP-0013 BBL-HTTP-0015 BBL-HTTP-0016 BBL-HTTP-0018 BBL-HTTP-0019 BBL-HTTP-0023 BBL-HTTP-0024 BBL-HTTP-0027 BBL-HTTP-0028 BBL-UDP-0001 BBL-UDP-0005 BBL-UDP-0006 BBL-UDP-0007 ipmi-cipher-zero ntp-mode6 ssh-keys tftp-open windows-eol 
- **Never ran:** BBL-EOL-0002 BBL-EOL-0008 device-type dns-recursion docker-registry-open ftp-anon k8s-api-anonymous kubelet-api-open kubelet-ro-open nfs-exports printer-raw-port rdp-security-layer smb-ms17-010 snmp-public tls-hostname winrm-http yarn-rm-open 

Notes: `ssh-keys` is quiet on purpose (Nmap cannot read RSA keys from current OpenSSH; `ssh-rsa-hostkey-probe`
detects the lab's short key). `tls-hostname` fired in a scan by host name (#179) but the lab scans by address.

**PROGRESS.md:** the unauthenticated-detection row's text is updated (115 checks, 74 fired, lab recall 94/94). Its
score stays **40**: the breadth cap (Nessus has well over 100,000 remote plugins) is the limit, not evidence; and the lab
is our own manifest. Total unchanged at 49%.
