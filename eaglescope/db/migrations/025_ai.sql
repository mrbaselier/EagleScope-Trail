-- Optional AI drafting for Verify templates. One row: the installation's settings.
--
-- The key is a credential. It is stored here, never returned by the API (only
-- "saved" or "not set"), and never written to the audit log. An environment
-- variable (EAGLESCOPE_AI_API_KEY) overrides it when set.

CREATE TABLE IF NOT EXISTS ai_settings (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    provider    TEXT NOT NULL DEFAULT 'off',   -- off / anthropic / openai
    model       TEXT NOT NULL DEFAULT '',
    api_key     TEXT NOT NULL DEFAULT '',
    daily_limit INTEGER NOT NULL DEFAULT 20,   -- drafts per day, a cost guard
    updated_at  TEXT
);
