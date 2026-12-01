-- A finding row is shared by every scan that sees the same fingerprint and keeps the text of the first scan. For
-- package findings that text names the installed version, which changes when the host is upgraded. When a later
-- scan's text differs, it is kept here for that scan, and reports of that scan read it instead of the shared row.
CREATE TABLE finding_snapshot (
  finding_id INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
  scan_id INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
  title TEXT NOT NULL, synopsis TEXT, description TEXT, remediation TEXT, product TEXT, version TEXT,
  PRIMARY KEY(finding_id, scan_id)
) WITHOUT ROWID;
CREATE INDEX idx_finding_snapshot_scan ON finding_snapshot(scan_id);
