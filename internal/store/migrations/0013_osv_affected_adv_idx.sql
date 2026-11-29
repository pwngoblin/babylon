-- osv_advisory(id) is the parent of osv_affected(advisory_id) with ON DELETE CASCADE. Without an index on the child
-- column, every deleted advisory scans the whole child table: removing 75,000 advisories took over 4 minutes,
-- with the index 2 seconds (measured on a copy of a 7.3M-row table).
CREATE INDEX idx_osv_affected_adv ON osv_affected(advisory_id);
