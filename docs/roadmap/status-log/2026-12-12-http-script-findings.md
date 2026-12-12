# 2026-12-12 — Cookie flags and internal IP disclosure from Nmap's default web scripts

**What:** two read-only native checks over output Nmap's default scripts already store in every NSE-enabled scan
(nothing extra is sent):

- `http-cookie-flags` → "Web Application Session Cookies Not Marked HttpOnly" (low) and, on HTTPS, "… Not Marked
  Secure" (low). One finding per issue per port; the evidence lists each cookie and the path that set it. The script
  only looks at session-cookie names (PHPSESSID, JSESSIONID, ASP.NET_SessionId, …), as Nessus's plugins do.
- `http-internal-ip` → "Web Server HTTP Header Internal IP Disclosure" (low), from `http-internal-ip-disclosure`
  (one HTTP/1.0 request without Host). The scanned address itself is not reported.

**Evidence:** both scripts had real output in a read-only copy of the local DB: DVWA (18083, and 80) set PHPSESSID
without HttpOnly; Solr (8983) answered with its container address 172.19.0.10. Unit tests use that output and the
script's documented example. Lab manifest gains `dvwa-cookie-httponly` and `solr-internal-ip`; not re-run here (the
lab is not started while the user is away).

Progress scores: unchanged.
