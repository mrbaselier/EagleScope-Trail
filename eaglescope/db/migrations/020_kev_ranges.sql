-- Version ranges for the KEV CVEs, from NVD's CVE API (configurations).
--
-- `kev_nvd` records each CVE that has been looked up, so a sync can resume.
-- `kev_ranges` holds only the entries NVD marks vulnerable. A product with no
-- rows here cannot be version-checked.
CREATE TABLE IF NOT EXISTS kev_nvd (
    cve_id     TEXT PRIMARY KEY,
    fetched_at TEXT NOT NULL,        -- ISO 8601, UTC
    status     TEXT NOT NULL,        -- ok | not_found
    row_count  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS kev_ranges (
    cve_id        TEXT NOT NULL,
    vendor        TEXT NOT NULL,     -- CPE vendor, lower case
    product       TEXT NOT NULL,     -- CPE product, lower case
    exact_version TEXT NOT NULL DEFAULT '',
    start_incl    TEXT NOT NULL DEFAULT '',
    start_excl    TEXT NOT NULL DEFAULT '',
    end_incl      TEXT NOT NULL DEFAULT '',
    end_excl      TEXT NOT NULL DEFAULT '',
    any_version   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS kev_ranges_cve ON kev_ranges (cve_id);
