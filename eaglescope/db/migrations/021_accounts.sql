-- Named accounts, login sessions, API tokens and an audit log (replaces the
-- single shared access key for everyday use; the key only creates the first admin).
--
-- Passwords are stored as scrypt hashes. TOTP secrets are stored as given
-- (base32) and are protected by the data volume's permissions, not encrypted
-- at rest; see docs/verify-with-nuclei-plan.md, section 4.
-- Session and token values are never stored, only their SHA-256 hashes.

CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name         TEXT NOT NULL DEFAULT '',
    role                 TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    password_hash        TEXT NOT NULL,
    totp_secret          TEXT NOT NULL DEFAULT '',
    mfa_confirmed        INTEGER NOT NULL DEFAULT 0,
    totp_last_step       INTEGER NOT NULL DEFAULT -1,   -- replay guard
    recovery_hashes      TEXT NOT NULL DEFAULT '[]',    -- JSON list of SHA-256 hex
    must_change_password INTEGER NOT NULL DEFAULT 0,
    failed_logins        INTEGER NOT NULL DEFAULT 0,
    locked_until         TEXT,                          -- ISO 8601, UTC
    disabled_at          TEXT,
    created_at           TEXT NOT NULL,
    last_login_at        TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    expires_at TEXT NOT NULL                          -- absolute limit
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       TEXT NOT NULL,                           -- ISO 8601, UTC
    username TEXT NOT NULL DEFAULT '',
    action   TEXT NOT NULL,
    object   TEXT NOT NULL DEFAULT '',
    outcome  TEXT NOT NULL,                           -- ok | denied | failed
    detail   TEXT NOT NULL DEFAULT '',
    source   TEXT NOT NULL DEFAULT 'web'              -- web | api | cli
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_events(at);
