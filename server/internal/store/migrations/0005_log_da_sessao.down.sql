-- Desfaz 0005.
ALTER TABLE probe_runs DROP COLUMN log_json;
ALTER TABLE scans DROP COLUMN log_json;
