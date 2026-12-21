-- Every open host:port the port scan found in a run, web or not. Before this, only the
-- HTTP-reachable ones were kept: the rest were used to pick probes and then dropped.
CREATE TABLE IF NOT EXISTS open_ports (
    run_id  INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    host    TEXT    NOT NULL,
    port    INTEGER NOT NULL,
    PRIMARY KEY (run_id, host, port)
);
CREATE INDEX IF NOT EXISTS open_ports_host ON open_ports (run_id, host);
