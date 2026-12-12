# 2026-12-12 — The lab's anonymous-FTP service was not anonymous

`babylon checks proof` listed `ftp-anon` as never run. The lab's `ftp-anon` service (fauria/vsftpd, port 12121,
tagged `[VERIFY]` since it was added) set `ANONYMOUS_ACCESS=YES`, a variable that image does not read: by hand,
`USER anonymous` got `530 Login incorrect`, and Nmap's `ftp-anon` printed nothing, so the check was never exercised.

Now a small Dockerfile on the same image (vsftpd 3.0.2 kept for the version expectations) enables anonymous,
read-only login. By hand: `230 Login successful`; Nmap: `Anonymous FTP login allowed (FTP code 230)`; live Babylon
scan: "Anonymous FTP Login Allowed" (medium). Manifest: `ftp-anonymous` (confirmed).

Progress scores: unchanged.
