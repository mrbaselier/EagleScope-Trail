-- A verdict on one check of one endpoint, from output the person pasted and the AI judged.
-- The pasted output itself is NOT stored: only its hash and length, so the record shows which
-- output was judged without keeping what it may contain. `evidence` is the one line the AI quoted.
CREATE TABLE IF NOT EXISTS check_verdicts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id         INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    endpoint_key   TEXT    NOT NULL,
    rule_id        TEXT    NOT NULL,
    verdict        TEXT    NOT NULL,
    reason         TEXT    NOT NULL DEFAULT '',
    evidence       TEXT    NOT NULL DEFAULT '',
    command_label  TEXT    NOT NULL DEFAULT '',
    output_sha256  TEXT    NOT NULL,
    output_chars   INTEGER NOT NULL,
    provider       TEXT    NOT NULL DEFAULT '',
    judged_by      TEXT    NOT NULL,
    judged_at      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS check_verdicts_endpoint ON check_verdicts (run_id, endpoint_key);
