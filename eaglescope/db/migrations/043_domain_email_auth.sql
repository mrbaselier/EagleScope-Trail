-- SPF, DKIM and DMARC of each typed domain, per run (scan/email_auth.py). One row per domain
-- the scan was asked to check. The JSON columns hold the parsed record and the plain findings.
CREATE TABLE IF NOT EXISTS domain_email_auth (
    run_id        INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    domain        TEXT    NOT NULL,
    spf_json      TEXT,
    dmarc_json    TEXT,
    dkim_json     TEXT    NOT NULL DEFAULT '{}',
    findings_json TEXT    NOT NULL DEFAULT '[]',
    PRIMARY KEY (run_id, domain)
);
