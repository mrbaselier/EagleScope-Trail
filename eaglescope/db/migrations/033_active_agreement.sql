-- An admin can choose which valid agreement a project runs under. Without a row here the
-- most recent agreement in force is used, as before.
CREATE TABLE IF NOT EXISTS project_active_agreement (
    project_id   INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    agreement_id INTEGER NOT NULL REFERENCES project_agreements(id) ON DELETE CASCADE,
    chosen_by    TEXT NOT NULL,
    chosen_at    TEXT NOT NULL
);
