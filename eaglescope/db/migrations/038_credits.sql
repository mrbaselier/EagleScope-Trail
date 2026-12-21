-- AdvancedScan credits: the price and payment settings, the purchases, and an append-only ledger.
-- The balance is the sum of the ledger. Each purchase and each scan is credited or debited once.
ALTER TABLE site_settings ADD COLUMN credit_price_cents INTEGER NOT NULL DEFAULT 10000
    CHECK (credit_price_cents BETWEEN 100 AND 1000000);
ALTER TABLE site_settings ADD COLUMN payments_enabled INTEGER NOT NULL DEFAULT 0
    CHECK (payments_enabled IN (0, 1));
ALTER TABLE site_settings ADD COLUMN mollie_api_key TEXT NOT NULL DEFAULT '';
ALTER TABLE site_settings ADD COLUMN terms_text TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS credit_purchases (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    payment_id        TEXT UNIQUE,
    quantity          INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 20),
    amount_cents      INTEGER NOT NULL,
    status            TEXT NOT NULL DEFAULT 'open'
                      CHECK (status IN ('open', 'paid', 'failed', 'expired', 'canceled')),
    username          TEXT NOT NULL,
    buyer_name        TEXT NOT NULL,
    ip                TEXT NOT NULL DEFAULT '',
    user_agent        TEXT NOT NULL DEFAULT '',
    terms_version     TEXT NOT NULL,
    terms_accepted_at TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    paid_at           TEXT
);

CREATE TABLE IF NOT EXISTS credit_ledger (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL CHECK (kind IN ('purchase', 'grant', 'scan', 'refund')),
    delta         INTEGER NOT NULL,
    balance_after INTEGER NOT NULL,
    actor         TEXT NOT NULL,
    note          TEXT NOT NULL DEFAULT '',
    purchase_id   INTEGER REFERENCES credit_purchases(id),
    scan_id       INTEGER REFERENCES security_scans(id),
    created_at    TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS credit_ledger_purchase_once
    ON credit_ledger(purchase_id) WHERE purchase_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS credit_ledger_scan_once
    ON credit_ledger(scan_id, kind) WHERE scan_id IS NOT NULL;
