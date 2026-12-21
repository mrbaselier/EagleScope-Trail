-- Billing moves to the website and the licence server. The in-app credit ledger, purchases and
-- payment key are removed. The site_settings columns from 038 stay (unused), but any stored
-- payment key is cleared so no secret is left behind.
UPDATE site_settings SET mollie_api_key = '', terms_text = '';
DROP TABLE IF EXISTS credit_ledger;
DROP TABLE IF EXISTS credit_purchases;

-- The licence: the signed token this installation was given, and a random id that binds it.
ALTER TABLE site_settings ADD COLUMN license_token TEXT NOT NULL DEFAULT '';
ALTER TABLE site_settings ADD COLUMN installation_id TEXT NOT NULL DEFAULT '';
