-- Security scans (QuickScan now, AdvancedScan later). One row per scan request, kept after it
-- finishes so the list shows what ran, when, under which agreement, and who confirmed authority.
CREATE TABLE IF NOT EXISTS security_scans (
    id                     INTEGER PRIMARY KEY,
    project_id             INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind                   TEXT NOT NULL CHECK (kind IN ('quickscan')),
    domain                 TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed')),
    requested_by           TEXT NOT NULL,
    requested_at           TEXT NOT NULL,
    started_at             TEXT,
    finished_at            TEXT,
    agreement_id           INTEGER REFERENCES project_agreements(id) ON DELETE SET NULL,
    authority_confirmed_by TEXT,
    authority_confirmed_at TEXT,
    report_file            TEXT,
    error                  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_security_scans_project ON security_scans(project_id, requested_at);
