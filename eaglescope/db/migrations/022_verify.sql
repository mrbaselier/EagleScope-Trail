-- Verify with Nuclei, phase 1: the template library, project agreements, runs
-- and their per-endpoint results. See docs/verify-with-nuclei-plan.md.

CREATE TABLE IF NOT EXISTS verify_templates (
    id          TEXT PRIMARY KEY,                 -- the template's own id
    name        TEXT NOT NULL,
    severity    TEXT NOT NULL,
    tags        TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL,                    -- the reviewed YAML, as imported
    sha256      TEXT NOT NULL,
    source      TEXT NOT NULL CHECK (source IN ('curated', 'own')),
    archived_at TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- One agreement per signing. The project may have several over time; a run
-- uses the one that is in force. Revoking one stops runs under it at once.
CREATE TABLE IF NOT EXISTS project_agreements (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    customer          TEXT NOT NULL,
    scope             TEXT NOT NULL,
    statement_version TEXT NOT NULL,
    statement_text    TEXT NOT NULL,
    templates         TEXT NOT NULL DEFAULT '[]',   -- JSON: [{"id": ..., "sha256": ...}]
    techniques        TEXT NOT NULL DEFAULT '[]',   -- JSON: re-check technique names
    valid_from        TEXT NOT NULL,                -- YYYY-MM-DD
    valid_until       TEXT NOT NULL,                -- YYYY-MM-DD
    signed_by         INTEGER REFERENCES users(id) ON DELETE SET NULL,
    signed_by_name    TEXT NOT NULL,
    signed_at         TEXT NOT NULL,
    document_sha256   TEXT,
    revoked_at        TEXT,
    revoked_by_name   TEXT,
    revoke_reason     TEXT
);
CREATE INDEX IF NOT EXISTS idx_agreements_project ON project_agreements(project_id);

CREATE TABLE IF NOT EXISTS verify_runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    agreement_id   INTEGER NOT NULL REFERENCES project_agreements(id),
    run_ref        INTEGER,                          -- the scan run the endpoints came from
    started_by     TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN
                     ('running', 'done', 'cancelled', 'failed', 'interrupted')),
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    endpoint_count INTEGER NOT NULL,
    template_ids   TEXT NOT NULL,                    -- JSON list of template ids
    total          INTEGER NOT NULL,                 -- endpoints x templates
    done           INTEGER NOT NULL DEFAULT 0,
    rate           INTEGER NOT NULL,
    concurrency    INTEGER NOT NULL,
    preview_hash   TEXT NOT NULL,
    nuclei_version TEXT NOT NULL DEFAULT '',
    error          TEXT NOT NULL DEFAULT '',
    started_at     TEXT NOT NULL,
    finished_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_verify_runs_project ON verify_runs(project_id);

CREATE TABLE IF NOT EXISTS verify_results (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL REFERENCES verify_runs(id) ON DELETE CASCADE,
    project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    endpoint_key TEXT NOT NULL,
    template_id  TEXT NOT NULL,
    template_sha256 TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('matched', 'not_matched', 'error', 'skipped')),
    severity     TEXT NOT NULL DEFAULT '',
    matched_url  TEXT NOT NULL DEFAULT '',
    matcher      TEXT NOT NULL DEFAULT '',
    evidence     TEXT NOT NULL DEFAULT '',            -- capped, secrets masked
    checked_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verify_results_endpoint
    ON verify_results(project_id, endpoint_key);
