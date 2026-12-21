-- Passive evidence: favicon hash, the component list (software bill), and
-- the screenshot location.
--
-- `endpoints.jarm_hash`, `favicon_md5` and `screenshot_path` already existed
-- as reserved columns (001_init.sql). They are filled now. This migration adds
-- the two favicon columns httpx reports, and the endpoint_components table
-- that lists every product found on an endpoint and where each came from.
--
-- `endpoints.screenshot_path` now holds a path RELATIVE to the run's evidence
-- directory (data/evidence/<run_key>/). Earlier runs stored an absolute scratch
-- path, which the screen cannot use, so they show no screenshot.

ALTER TABLE endpoints ADD COLUMN favicon_hash TEXT;   -- httpx `favicon` (mmh3, Shodan style)
ALTER TABLE endpoints ADD COLUMN favicon_url  TEXT;

CREATE TABLE IF NOT EXISTS endpoint_components (
    run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    host       TEXT    NOT NULL,
    port       INTEGER NOT NULL,
    kind       TEXT    NOT NULL,    -- server | os | language | framework | cms | library | technology | service
    name       TEXT    NOT NULL,
    version    TEXT    NOT NULL DEFAULT '',
    sources    TEXT    NOT NULL,    -- comma-separated: response-header, cookie, html-meta, script-src, httpx-tech, probe
    evidence   TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, host, port, name, version)
);

CREATE INDEX IF NOT EXISTS idx_components_name ON endpoint_components(run_id, name);
CREATE INDEX IF NOT EXISTS idx_endpoints_favicon ON endpoints(run_id, favicon_hash);
CREATE INDEX IF NOT EXISTS idx_endpoints_jarm ON endpoints(run_id, jarm_hash);
