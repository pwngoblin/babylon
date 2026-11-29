-- Weakness classes declared by a check itself (misconfigurations have no CVE to inherit one from).
-- CWEs of CVE-bearing findings are read from the cve table at report time and need no rows here.
CREATE TABLE finding_cwe (
  finding_id INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
  cwe TEXT NOT NULL,
  PRIMARY KEY(finding_id, cwe)
);
