-- The disclaimer acceptance: the major version it was given for, who accepted it, and when.
ALTER TABLE site_settings ADD COLUMN disclaimer_major TEXT;
ALTER TABLE site_settings ADD COLUMN disclaimer_by TEXT;
ALTER TABLE site_settings ADD COLUMN disclaimer_at TEXT;
