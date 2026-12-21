-- Verify with Nuclei, phase 2: the text of every template body ever stored, by hash.
-- verify_templates keeps only the current body of each id; a run records a hash,
-- and this table lets that hash still be resolved to the exact text that was run.
CREATE TABLE IF NOT EXISTS verify_template_bodies (
    sha256 TEXT PRIMARY KEY,
    body TEXT NOT NULL,
    first_seen_at TEXT NOT NULL
);
