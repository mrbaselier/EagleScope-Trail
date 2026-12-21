-- Settings for the whole installation. One row.
-- public_url: the address customers can reach, used in signing links, e.g.
-- http://192.168.1.20:8099. Empty means "the address the admin is using".
CREATE TABLE IF NOT EXISTS site_settings (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    public_url  TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO site_settings (id) VALUES (1);
