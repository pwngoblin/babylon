# Vulnerability Scanner Architecture & CVE Mapping Guide

This document outlines how enterprise vulnerability scanners (like Nessus) discover vulnerabilities, map them to CVE identifiers, and how to replicate this pipeline in a custom scanner engine.

---

## 1. Where CVEs Come From (The Intelligence Pipeline)

Scanners do not "guess" or infer CVE IDs from abstract symptoms. A CVE ID (e.g., `CVE-2024-XXXX`) is assigned by a CVE Numbering Authority (CNA) via MITRE/NVD and linked to scanner checks through a structured pipeline:

1. **Upstream Advisories & Feeds:**
   * Vendor advisories (Microsoft MSRC, Red Hat Security Data, Apple, Cisco, etc.)
   * Standardized databases (NVD, OSV, CISA KEV)
   * Package ecosystem advisories (Debian Security Tracker, Ubuntu USN, Alpine SecDB)
2. **Signature / Plugin Authoring:**
   * Security researchers translate advisories into executable checks (e.g., NASL scripts in Nessus or YAML templates in Nuclei).
   * Each check embeds static metadata: `cve_ids`, `cwe_ids`, `cpe`, `cvss_score`, `affected_versions`, and `remediation`.
3. **Feed Synchronization:**
   * The scanner downloads updated check definitions and indexes their metadata locally.
   * When a check triggers against a target, the engine reports the pre-mapped CVE IDs attached to that check.

> **Cardinality Note:** One check can map to **many CVEs** (e.g., cumulative patch checks or broad version ranges), and one CVE can have **multiple checks** (e.g., an unauthenticated banner check + an authenticated local package check).

---

## 2. Core Vulnerability Detection Mechanisms

A scanner engine typically runs checks across three primary detection methods, ordered by speed, noise, and confidence:

### A. Version, Banner & Inventory Fingerprinting
* **Unauthenticated Network Fingerprinting:**
  * Parsing HTTP `Server` / `X-Powered-By` headers, SSH banners, SMTP/FTP greetings, TLS certificates, SNMP OIDs, or SMB dialects.
  * Matching extracted product names and versions against vulnerable version ranges.
  * *Limitation:* Prone to false positives on Linux distributions that backport security patches without changing upstream version strings.
* **Authenticated Local Inspection (High Confidence):**
  * Connecting via SSH (Linux/macOS/network appliances) or WinRM/SMB/WMI (Windows).
  * Querying native package managers (`dpkg`, `rpm`, `apk`, `brew`) or Windows Registry/WMI uninstall keys and binary file versions/hashes.
  * Comparing installed package versions against vendor-specific fixed versions.

### B. Active / Behavioral Probing (Safe Checks)
* Sending crafted, non-destructive protocol requests (malformed headers, specific HTTP methods, path traversal probes, TLS handshakes, or RPC calls).
* Analyzing response status codes, timing differences, error messages, or leaked state that distinguish vulnerable code paths from patched ones.
* Used when version numbers are hidden, ambiguous, or unreliable.

### C. State Correlation & Inference
* Using facts gathered in earlier scan phases (e.g., `port 443 -> HTTPS`, `OS -> Windows Server 2022`) to gate downstream checks.
* Avoiding wasted network traffic by only running IIS checks on Windows HTTP servers, or flagging misconfigurations (e.g., weak ciphers, SMB signing disabled) without needing a specific CVE.

---

## 3. Recommended Architecture for a Custom Nessus Replica

To keep a custom scanner fast, modular, and easy to extend, separate **fact collection**, **check execution**, and **CVE metadata indexing**:

### Phase 1: Target Discovery & Fact Store
Run host discovery, port scanning, and service/OS fingerprinting first. Store results in a per-host **Fact Store** (in-memory dict/struct or SQLite/Redis):
```json
{
  "host": "10.0.0.15",
  "os": "ubuntu-22.04",
  "open_ports": [22, 80, 443],
  "services": {
    "80": { "protocol": "http", "banner": "nginx/1.18.0" }
  },
  "packages": {
    "openssl": "3.0.2-0ubuntu1.10"
  }
}
```

### Phase 2: Dual-Mode Check Engine
Support two formats for vulnerability checks:
1. **Declarative Rules (YAML/JSON):** Fast, data-driven checks for CPE/package version comparisons, HTTP status/body/header regex matching, and config audits.
2. **Scripted Plugins (Python/Go/Lua):** Full programmatic checks for multi-step authentication, binary protocol handshakes, and complex behavioral probes.

### Phase 3: Decoupled CVE & Advisory Index
Keep vulnerability metadata separate from scanner core logic so feeds can be updated independently:
* **Ingest:** Pull from NVD/OSV JSON feeds to populate a local SQLite/JSON advisory database (`cpe` + `version_range` -> `CVE`, `CVSS`, `description`).
* **Correlate:** Match facts from Phase 1 against the advisory index *and* run targeted Phase 2 plugins, deduplicating findings by `(host, port, cve_id)` before generating the final report.