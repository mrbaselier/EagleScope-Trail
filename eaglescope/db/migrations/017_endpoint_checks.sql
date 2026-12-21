-- Technical re-checks of known endpoints (see scan/recheck.py).
--
-- One observation per project, endpoint and technique: a new check replaces
-- the previous one. Re-checks never add endpoints or runs, so they do not
-- touch the estate baseline, the scale check or the diff.
CREATE TABLE IF NOT EXISTS endpoint_checks (
    project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    endpoint_key TEXT NOT NULL,            -- host:port, stable across runs
    technique    TEXT NOT NULL,
    status       TEXT NOT NULL,            -- ok | failed | skipped
    detail       TEXT NOT NULL DEFAULT '',
    result_json  TEXT NOT NULL DEFAULT '{}',
    checked_at   TEXT NOT NULL,            -- ISO 8601, UTC
    PRIMARY KEY (project_id, endpoint_key, technique)
);
