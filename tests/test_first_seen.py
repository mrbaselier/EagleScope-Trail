"""Newly discovered: each name carries the date and scan it was first found in."""
from __future__ import annotations

import pytest

from eaglescope.api import routes
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate


@pytest.fixture()
def conn(tmp_path, monkeypatch):
    cfg = load_config()
    monkeypatch.setattr(cfg, "data_dir", tmp_path)
    c = connect(tmp_path / "t.sqlite")
    migrate(c)
    c.execute("INSERT INTO projects (id, slug, name, created_at) VALUES (1, 'p', 'P', '2026-01-01')")
    c.execute("INSERT INTO runs (id, project_id, run_key, label, started_at, ingested_at, source_file,"
              " raw_sha256, content_sha256) VALUES (1, 1, 'k1', 'March sweep', '2026-03-01T10:00:00Z',"
              " '2026-03-01', 'a.csv', 'r1', 'c1')")
    c.execute("INSERT INTO runs (id, project_id, run_key, label, started_at, ingested_at, source_file,"
              " raw_sha256, content_sha256) VALUES (2, 1, 'k2', NULL, '2026-04-01T10:00:00Z',"
              " '2026-04-01', 'b.csv', 'r2', 'c2')")
    c.execute("INSERT INTO cert_names (run_id, cert_sha256, name, name_kind, in_scope) "
              "VALUES (2, 'c', 'old.example.net', 'san_dns', 0)")
    c.execute("INSERT INTO cert_names (run_id, cert_sha256, name, name_kind, in_scope) "
              "VALUES (1, 'c', 'old.example.net', 'san_dns', 0)")
    c.execute("INSERT INTO dns_records (run_id, name, record_type, value, in_scope) "
              "VALUES (2, 'host.example.net', 'PTR', '10.0.0.9', 0)")
    c.commit()
    return c


def test_a_certificate_name_reports_the_earliest_scan_that_found_it(conn):
    row = routes._first_seen(conn, 1, routes._FIRST_CERT_NAME, "old.example.net")
    assert row == {"first_seen_at": "2026-03-01T10:00:00Z", "first_seen_scan": "March sweep",
                   "first_seen_run_id": 1}


def test_a_reverse_dns_name_reports_its_scan_and_falls_back_to_the_run_key(conn):
    row = routes._first_seen(conn, 1, routes._FIRST_PTR_NAME, "host.example.net")
    assert row["first_seen_scan"] == "k2"
    assert row["first_seen_at"] == "2026-04-01T10:00:00Z"


def test_a_name_no_scan_recorded_has_no_date(conn):
    row = routes._first_seen(conn, 1, routes._FIRST_CERT_NAME, "nothing.example.net")
    assert row == {"first_seen_at": None, "first_seen_scan": None, "first_seen_run_id": None}


def test_another_project_never_supplies_the_date(conn):
    conn.execute("INSERT INTO projects (id, slug, name, created_at) VALUES (2, 'q', 'Q', '2026-01-01')")
    conn.commit()
    assert routes._first_seen(conn, 2, routes._FIRST_CERT_NAME, "old.example.net")["first_seen_run_id"] is None
