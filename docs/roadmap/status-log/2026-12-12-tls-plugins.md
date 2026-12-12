# One finding per TLS weakness (2026-12-12)

**Gap:** Babylon folded every TLS problem on a port into one "TLS Configuration Weaknesses" finding. Nessus reports
them apart (protocol versions, SWEET32, RC4, NULL, anonymous, export, Logjam, expired, self-signed, weak hash, short
key), each with its own CVEs and fix, so they can be compared, tracked and closed one by one. SWEET32 and Logjam were
not detected at all: 3DES is graded C by ssl-enum-ciphers (only D-F counted as weak), and key exchange sizes were
not kept.

**What**
- 17 TLS issues, written in our own words, each its own finding with a stable per-issue fingerprint (new `Key` on
  native findings): SSLv2, SSLv3 (POODLE), TLS 1.0, TLS 1.1, no TLS 1.2/1.3, 64-bit block ciphers (SWEET32), RC4,
  NULL, anonymous, export (FREAK), DH 1024 or less (Logjam), expired, not yet valid, expiring within 30 days,
  self-signed, MD5/SHA-1 signature, RSA under 2048 bits.
- Nmap's `kex_info` (for example "dh 1024") is now parsed and stored with each cipher.
- The Go handshake probe (`tls-probe`) uses the same classifier and now only covers TLS ports Nmap's scripts did not
  describe, so nothing is reported twice.
- Lab: `weak-tls`, nginx on Debian jessie (OpenSSL 1.0.1t) with a self-signed SHA-1 RSA-1024 certificate and a 1024-bit
  DH group. 10 expectations, and SSLv3 as a forbidden finding (that OpenSSL refuses it).

**Measured** (basic scan of the container, checked first with `nmap --script ssl-enum-ciphers,ssl-cert`): all 10
weaknesses the server has are reported as 10 separate confirmed findings, with CVE-2016-2183 (SWEET32),
CVE-2013-2566/CVE-2015-2808 (RC4) and CVE-2015-4000 (Logjam). SSLv2, SSLv3 and export suites are covered by unit
tests only: no OpenSSL build we can run in the lab still offers them.

**Score:** unchanged. This is breadth within unauthenticated detection, whose score is limited by plugin count
against Nessus, and the limit is not re-measured here.
