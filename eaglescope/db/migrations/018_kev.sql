-- CISA Known Exploited Vulnerabilities: a local copy of the catalogue.
--
-- Global, not per project: the catalogue is the same for every estate. It is
-- replaced whole on each sync, so a CVE CISA removes is removed here too.
CREATE TABLE IF NOT EXISTS kev_catalog (
    cve_id      TEXT PRIMARY KEY,          -- CVE-YYYY-NNNN
    vendor      TEXT NOT NULL DEFAULT '',  -- vendorProject, as CISA writes it
    product     TEXT NOT NULL DEFAULT '',
    name        TEXT NOT NULL DEFAULT '',  -- vulnerabilityName
    date_added  TEXT NOT NULL DEFAULT '',  -- YYYY-MM-DD
    due_date    TEXT NOT NULL DEFAULT '',
    ransomware  INTEGER NOT NULL DEFAULT 0 -- knownRansomwareCampaignUse == Known
);

-- One row: where the copy came from and when it was taken.
CREATE TABLE IF NOT EXISTS kev_sync (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    catalog_version TEXT NOT NULL DEFAULT '',
    released        TEXT NOT NULL DEFAULT '',
    count           INTEGER NOT NULL DEFAULT 0,
    source          TEXT NOT NULL DEFAULT '',  -- the URL, or "file"
    synced_at       TEXT NOT NULL              -- ISO 8601, UTC
);
