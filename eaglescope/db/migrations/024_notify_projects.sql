-- Notifications per project, managed in the web app.
--
-- Replaces config/notify.yaml, which was one routing for the whole installation.
-- Each project now has its own switch, trigger settings and targets. The ledger
-- (`notifications`, migration 006) is unchanged: it is already keyed per project
-- and per target.
--
-- A target's `url` is a credential (a Slack or Teams webhook, a Discord webhook,
-- or a Signal bridge address). It is stored here, never in git, and the API only
-- ever returns it masked.

CREATE TABLE IF NOT EXISTS notify_settings (
    project_id  INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    enabled     INTEGER NOT NULL DEFAULT 0,
    triggers    TEXT NOT NULL DEFAULT '{}',   -- JSON: trigger name -> its settings
    updated_at  TEXT
);

CREATE TABLE IF NOT EXISTS notify_targets (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,                -- slack / teams / discord / signal / webhook
    url         TEXT NOT NULL,
    extra       TEXT NOT NULL DEFAULT '{}',   -- JSON: signal sender and recipients
    enabled     INTEGER NOT NULL DEFAULT 1,
    redact      INTEGER NOT NULL DEFAULT 0,   -- pseudonymise hostnames for this channel
    created_at  TEXT NOT NULL,
    UNIQUE(project_id, name)
);
