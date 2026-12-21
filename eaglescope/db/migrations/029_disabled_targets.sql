-- Domains and addresses an operator disabled for one project. A disabled domain also
-- covers its subdomains. Nothing sends traffic to a disabled name: scans, schedules,
-- re-checks and Nuclei runs all refuse or skip it. Enabling deletes the row.
CREATE TABLE IF NOT EXISTS disabled_targets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    value        TEXT NOT NULL,
    disabled_at  TEXT NOT NULL,
    disabled_by  TEXT NOT NULL DEFAULT '',
    UNIQUE (project_id, value)
);
