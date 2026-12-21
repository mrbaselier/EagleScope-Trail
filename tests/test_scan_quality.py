"""Scan quality: is a scan complete enough to read its scores, and the risk
payload that carries the per-host bucket scores and coverage."""
from __future__ import annotations

from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope.analytics import scan_quality
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def ingested(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    pipeline.ingest(conn, cfg, FIXTURE, project="q", label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=None)
    yield conn
    conn.close()


def _run(conn):
    return conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()


def _by_key(result):
    return {c["key"]: c for c in result["checks"]}


def test_every_check_has_a_value_a_threshold_and_a_reason(ingested):
    result = scan_quality.assess(ingested, _run(ingested))
    keys = set(_by_key(result))
    assert keys == {"answered", "resolved", "titled", "software", "complete"}
    for check in result["checks"]:
        assert 0.0 <= check["value"] <= 1.0
        assert check["why"]
        assert check["passed"] == (check["value"] >= check["threshold"])
    assert result["passed"] == sum(1 for c in result["checks"] if c["passed"])
    assert result["total"] == len(result["checks"])


def test_a_truncated_run_fails_the_completeness_check(ingested):
    run = _run(ingested)
    ingested.execute("UPDATE runs SET incomplete = 1 WHERE id = ?", (run["id"],))
    ingested.commit()
    result = scan_quality.assess(ingested, _run(ingested))
    assert _by_key(result)["complete"]["passed"] is False


def test_grade_follows_the_share_of_checks_passed(ingested):
    result = scan_quality.assess(ingested, _run(ingested))
    share = result["passed"] / result["total"]
    expected = "good" if share >= 0.85 else "fair" if share >= 0.6 else "poor"
    assert result["grade"] == expected


def test_a_run_with_no_endpoints_has_no_grade(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    conn.execute("INSERT INTO projects (slug, name, created_at) VALUES ('e', 'e', '2026-12-17T00:00:00Z')")
    conn.execute("INSERT INTO runs (project_id, run_key, started_at, completed_at, ingested_at, incomplete) "
                 "VALUES (1, 'empty', '2026-12-17T00:00:00Z', '2026-12-17T00:00:00Z', '2026-12-17T00:00:00Z', 0)")
    conn.commit()
    result = scan_quality.assess(conn, conn.execute("SELECT * FROM runs").fetchone())
    assert result["grade"] == "none" and result["checks"] == []
    conn.close()


@pytest.fixture()
def client(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def test_the_risk_summary_gives_each_host_its_buckets_and_coverage(ingested, client):
    res = client.get("/api/risk?project=q")
    assert res.status_code == 200, res.get_data(as_text=True)
    body = res.get_json()
    assert body["top_hosts"], "the sample has hosts to rank"
    for host in body["top_hosts"]:
        for key in ("exposure", "hygiene", "sensitivity", "known_exploitation", "coverage"):
            assert key in host
        assert host["exposure"] <= 30 and host["hygiene"] <= 25 and host["sensitivity"] <= 25
        assert host["known_exploitation"] <= 20
        assert host["coverage"] is None or 0.0 <= host["coverage"] <= 1.0
    assert "scan_quality" in body and body["scan_quality"]["checks"]


def test_each_bucket_score_is_a_whole_number_within_its_cap(ingested, client):
    body = client.get("/api/risk?project=q").get_json()
    for host in body["top_hosts"]:
        assert isinstance(host["exposure"], int) and 0 <= host["exposure"] <= 30
        assert isinstance(host["hygiene"], int) and 0 <= host["hygiene"] <= 25
        assert isinstance(host["sensitivity"], int) and 0 <= host["sensitivity"] <= 25
        assert isinstance(host["known_exploitation"], int) and 0 <= host["known_exploitation"] <= 20
