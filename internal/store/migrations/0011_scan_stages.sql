-- The stages a scan will run, recorded when it starts, so the UI can show
-- overall progress and an estimate even before later stages have any jobs.
ALTER TABLE scan ADD COLUMN stages_json TEXT NOT NULL DEFAULT '[]';
