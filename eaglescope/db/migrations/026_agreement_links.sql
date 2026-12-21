-- Agreements can be amended, can cover all current and future tests, and can be
-- signed by the customer through a link.
--
-- A signed agreement is never edited. An amendment is a new draft that the customer
-- signs in turn; until then the old agreement stays in force.

ALTER TABLE project_agreements ADD COLUMN all_tests INTEGER NOT NULL DEFAULT 0;
ALTER TABLE project_agreements ADD COLUMN signed_via TEXT NOT NULL DEFAULT 'admin';
ALTER TABLE project_agreements ADD COLUMN signer_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE project_agreements ADD COLUMN signer_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE project_agreements ADD COLUMN amends_id INTEGER;

-- A draft is prepared by an admin and signed by a customer. `offer_all` lets the
-- customer choose all current and future tests; `templates` is what the customer
-- may choose from when they specify tests.
CREATE TABLE IF NOT EXISTS agreement_drafts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    customer     TEXT NOT NULL DEFAULT '',
    scope        TEXT NOT NULL DEFAULT '',
    valid_from   TEXT NOT NULL,
    valid_until  TEXT NOT NULL,
    offer_all    INTEGER NOT NULL DEFAULT 1,
    templates    TEXT NOT NULL DEFAULT '[]',
    techniques   TEXT NOT NULL DEFAULT '[]',
    amends_id    INTEGER REFERENCES project_agreements(id) ON DELETE SET NULL,
    state        TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'signed', 'cancelled')),
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    signed_agreement_id INTEGER REFERENCES project_agreements(id) ON DELETE SET NULL
);

-- One live link per draft. Only the hash of the token is stored; the password is
-- stored as a scrypt hash. Wrong passwords lock the link.
CREATE TABLE IF NOT EXISTS agreement_links (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    draft_id        INTEGER NOT NULL REFERENCES agreement_drafts(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked          INTEGER NOT NULL DEFAULT 0,
    used_at         TEXT,
    created_by      TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_links_draft ON agreement_links(draft_id);
