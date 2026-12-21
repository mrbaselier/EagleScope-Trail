-- API tokens get a scope, chosen when the token is created. "full" is what every token
-- had before: the user's own role. The narrower scopes never reach admin-only routes.
ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'full';

-- An archived run is kept, with its results and exports, but hidden from lists and
-- never picked as "latest". Unarchive brings it back.
ALTER TABLE runs ADD COLUMN archived_at TEXT;
CREATE INDEX IF NOT EXISTS idx_runs_archived ON runs(archived_at);
