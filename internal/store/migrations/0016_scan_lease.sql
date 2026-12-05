-- A running scan refreshes its row every few seconds. Another process (the web UI, a second CLI) can then tell a scan
-- that is running elsewhere from one that was left behind by a crash, instead of guessing from the status column.
CREATE TABLE IF NOT EXISTS scan_lease (
  scan_id INTEGER PRIMARY KEY,
  owner   TEXT    NOT NULL,
  beat    INTEGER NOT NULL
);
