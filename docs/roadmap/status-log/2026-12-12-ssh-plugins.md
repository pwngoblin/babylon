# One finding per SSH weakness, and Terrapin (2026-12-12)

**Gap:** every weak SSH algorithm went into one "SSH Server Supports Weak Algorithms" finding, where Nessus has a
plugin each for CBC ciphers, weak MACs, weak key exchange and weak ciphers. Terrapin (CVE-2023-48795) was only a
tentative CVE from version matching, although the server's algorithm lists decide it.

**What** (same check, `ssh-weak-algorithms`, one keyed finding per issue, our own wording)
- Weak encryption (arcfour, single DES, none), CBC mode ciphers, weak MACs (MD5, 96- and 64-bit), weak key exchange
  (SHA-1, 1024-bit groups), DSA host key.
- Terrapin: ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC algorithm, offered without
  `kex-strict-s-v00@openssh.com`. No claim when the key exchange list is missing from the script output.

**Measured:** lab OpenSSH 8.4 (port 12222; algorithms checked by hand with ssh2-enum-algos) gives "SSH Weak MAC
Algorithms Enabled" (umac-64@openssh.com) and Terrapin, confirmed, with CVE-2023-48795. The manifest's single
"weak algorithms" expectation became these two.

**Left:** CPE matching still reports CVE-2023-48795 for OpenSSH 8.4 as a separate tentative finding; merging a
version-based CVE into a configuration finding with the same CVE on the same port is a correlation task of its own.

**Score:** unchanged.
