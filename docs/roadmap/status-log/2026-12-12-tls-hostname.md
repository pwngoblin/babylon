# TLS certificate host name (2026-12-12)

**Gap:** Nessus reports a certificate that is not valid for the name the host was scanned by ("SSL Certificate with
Wrong Hostname"). Babylon had no host name to judge against: the scope guard resolves names to addresses and Nmap is
given the address (so DNS cannot move a scan out of scope), so the name never reached the checks.

**What:** at scan creation, each target given as a name records that name (KB `Host/scan-name`) on the address it
resolved to. `tls-hostname` (read-only: it uses the certificate Nmap's ssl-cert recorded) compares it with the DNS
subject alternative names, or the common name when there are none; case-insensitive, `*` only as a whole leftmost
label. Reverse-DNS names are not used: they rarely appear on certificates and would flag most internal hosts. Mapped to
NIST SC-8 and SC-17.

**Measured:** scanning `localhost` on the lab's TLS ports: two findings, "scanned as localhost; the certificate names:
weak-tls.lab" (14443) and "... app.lab" (14444). Hosts scanned by address skip the check, saying why.

**Not done:** certificates only the Go probe saw (ports where ssl-cert was silent) are not judged; IP-address SANs are
not parsed from ssl-cert.

**Score:** unchanged.
