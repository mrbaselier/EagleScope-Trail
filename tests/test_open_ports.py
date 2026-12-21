"""Open ports: every host:port naabu finds is kept with the run, web or not."""
from __future__ import annotations

from pathlib import Path

import pytest

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import correlate, pipeline
from eaglescope.scan.runner import _open_port_records

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


def test_pairs_become_records_and_an_ipv6_host_keeps_its_colons():
    records = _open_port_records(["gw.example.nl:22", "10.0.0.1:161", "[2001:db8::1]:443", "bad", "x:abc"])
    assert {"host": "gw.example.nl", "port": 22} in records
    assert {"host": "10.0.0.1", "port": 161} in records
    assert {"host": "[2001:db8::1]", "port": 443} in records
    assert len(records) == 3


def test_the_sidecar_loader_reads_open_ports():
    corr = correlate.load({"open_ports": [{"host": "fw.example.nl", "port": 4500}]})
    assert corr.open_ports == [{"host": "fw.example.nl", "port": 4500}]


def test_an_ingested_run_keeps_its_open_ports_including_non_web(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    corr = {"open_ports": [{"host": "fw.example.nl", "port": 22},
                           {"host": "fw.example.nl", "port": 443},
                           {"host": "fw.example.nl", "port": 161}],
            "collectors": {}}
    pipeline.ingest(conn, cfg, FIXTURE, project="ports-test", label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=corr)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    ports = sorted(r[0] for r in conn.execute(
        "SELECT port FROM open_ports WHERE run_id = ? AND host = 'fw.example.nl'", (run_id,)))
    assert ports == [22, 161, 443]
    conn.close()


def test_a_run_without_a_sidecar_has_no_open_ports(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    pipeline.ingest(conn, cfg, FIXTURE, project="ports-none", label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=None)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert conn.execute("SELECT COUNT(*) FROM open_ports WHERE run_id = ?", (run_id,)).fetchone()[0] == 0
    conn.close()
