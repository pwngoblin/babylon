# Naming services from Nmap's fingerprint: CQL and HTTP (2026-12-12)

**Gap:** light version detection left two lab services "unknown" in every full_unauth scan: Cassandra 5.0 on 9042 and
OWASP Juice Shop on 13000. Checks keyed on the service name skip unknown ports. The Cassandra check keys on its port,
so only the inventory suffered there, but the native web checks (HSTS, clickjacking and cleartext-login page checks)
never ran on 13000.

**What:** two exact-reply signatures next to the AMQP one (#133), from the real fingerprints of those scans:
- `cassandra`: a CQL ERROR frame (response header 0x81-0x86, then "Invalid or unsupported protocol version");
- `http`: a reply to one of Nmap's HTTP probes (GetRequest, HTTPOptions, FourOhFourRequest) that starts with an
  HTTP/1.x status line. A status line answering a non-HTTP probe, or HTTP text later in a reply, does not count.
A service Nmap named is never renamed.

**Measured:** unit tests on the lab fingerprints and near-misses (TLS alert, FTP banner quoting HTTP, status line to
GenericLines). The existing AMQP-strictness case (an HTTP 200 reply carrying AMQP bytes in its body) is now named
`http`, which is what it is. The parser test on the stored lab scan now sees 13000 as http.

**Score:** unchanged.
