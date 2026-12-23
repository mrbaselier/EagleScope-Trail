-- Online licence activation (Pro): the licence key the customer entered, the licence server it is checked
-- against, when a check last succeeded, and the reason of the last refusal shown to the administrator.
-- The key is a secret that allows activation, so it is kept only here and never written to the audit log.
ALTER TABLE site_settings ADD COLUMN licence_key TEXT NOT NULL DEFAULT '';
ALTER TABLE site_settings ADD COLUMN licence_server TEXT NOT NULL DEFAULT '';
ALTER TABLE site_settings ADD COLUMN licence_checked_at TEXT NOT NULL DEFAULT '';
ALTER TABLE site_settings ADD COLUMN licence_notice TEXT NOT NULL DEFAULT '';
