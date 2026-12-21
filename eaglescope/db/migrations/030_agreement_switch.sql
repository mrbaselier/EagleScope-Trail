-- The agreement requirement for Verify (Nuclei) checks. On by default.
-- Off: checks need no agreement, and every active template and endpoint can be checked.
-- Disabled domains still apply either way.
ALTER TABLE site_settings ADD COLUMN require_agreement INTEGER NOT NULL DEFAULT 1
    CHECK (require_agreement IN (0, 1));

-- A run started while the requirement is off has no agreement, so the column must allow NULL.
-- SQLite cannot change a column's nullability, so the table is rebuilt. Foreign keys are off
-- during the rebuild, so that dropping the old table does not delete the results that point to it.
PRAGMA foreign_keys = OFF;
CREATE TABLE verify_runs_new (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    agreement_id   INTEGER REFERENCES project_agreements(id),
    run_ref        INTEGER,
    started_by     TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN
                     ('running', 'done', 'cancelled', 'failed', 'interrupted')),
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    endpoint_count INTEGER NOT NULL,
    template_ids   TEXT NOT NULL,
    total          INTEGER NOT NULL,
    done           INTEGER NOT NULL DEFAULT 0,
    rate           INTEGER NOT NULL,
    concurrency    INTEGER NOT NULL,
    preview_hash   TEXT NOT NULL,
    nuclei_version TEXT NOT NULL DEFAULT '',
    error          TEXT NOT NULL DEFAULT '',
    started_at     TEXT NOT NULL,
    finished_at    TEXT
);
INSERT INTO verify_runs_new (id, project_id, agreement_id, run_ref, started_by, state,
    cancel_requested, endpoint_count, template_ids, total, done, rate, concurrency,
    preview_hash, nuclei_version, error, started_at, finished_at)
SELECT id, project_id, agreement_id, run_ref, started_by, state,
    cancel_requested, endpoint_count, template_ids, total, done, rate, concurrency,
    preview_hash, nuclei_version, error, started_at, finished_at FROM verify_runs;
DROP TABLE verify_runs;
ALTER TABLE verify_runs_new RENAME TO verify_runs;
CREATE INDEX IF NOT EXISTS idx_verify_runs_project ON verify_runs(project_id);
PRAGMA foreign_keys = ON;
