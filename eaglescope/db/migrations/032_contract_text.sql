-- The two texts a customer reads above the choice on the signing page. Empty means the
-- built-in default, so a fresh install shows the standard wording.
ALTER TABLE site_settings ADD COLUMN contract_text_all TEXT NOT NULL DEFAULT '';
ALTER TABLE site_settings ADD COLUMN contract_text_specific TEXT NOT NULL DEFAULT '';
