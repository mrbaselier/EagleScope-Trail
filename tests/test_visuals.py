"""Dashboard chart data: the numbers reconcile with the stored findings and runs."""
from __future__ import annotations

import random
import sys

import pytest
from _auth_helpers import bearer_for_admin
from test_diff import FIXTURE, TOOLS, _read, _shift, _write

from eaglescope.analytics import visuals
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.server import create_app


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def two_runs(tmp_path, cfg):
    """A baseline and a changed second run, ingested into one project."""
    sys.path.insert(0, str(TOOLS))
    from make_synthetic_runs import mutate

    rows, fields = _read(FIXTURE)
    baseline = [dict(r) for r in rows]
    _shift(baseline, -14)
    run1 = tmp_path / "run1.csv"
    _write(run1, baseline, fields)

    second = [dict(r) for r in rows]
    _shift(second, -7)
    mutate(second, random.Random(7), 2)
    second = [r for r in second if not r.pop("_drop", None)]
    run2 = tmp_path / "run2.csv"
    _write(run2, second, fields)

    conn = connect(cfg.db_path)
    migrate(conn)
    pipeline.ingest(conn, cfg, run1, project="v", label="week 1",
                    allow_incomplete=True, allow_drift=True, keep_raw=False)
    pipeline.ingest(conn, cfg, run2, project="v", label="week 2",
                    allow_incomplete=True, allow_drift=True, keep_raw=False)
    yield conn
    conn.close()


def _latest(conn):
    return conn.execute("SELECT * FROM runs WHERE duplicate_of IS NULL "
                        "ORDER BY started_at DESC, id DESC LIMIT 1").fetchone()


def test_the_payload_has_every_chart(two_runs):
    data = visuals.build(two_runs, _latest(two_runs))
    assert {"age", "scan_health", "radar", "flow", "treemap", "bubble", "ports"} <= set(data)
    assert data["previous_run"] is not None
    assert len(data["radar"]["current"]) == 6
    assert data["radar"]["previous"] is not None


def test_the_flow_reconciles_with_the_findings(two_runs):
    run = _latest(two_runs)
    data = visuals.build(two_runs, run)["flow"]
    assert data["available"] is True
    nodes = {n["id"]: n["count"] for n in data["nodes"]}
    # Still open plus fixed is exactly what was open before.
    assert nodes["kept"] + nodes["fixed"] == nodes["before"]
    # Still open plus new is exactly what is open now.
    assert nodes["kept"] + nodes["new"] == nodes["now"]
    open_now = two_runs.execute(
        "SELECT COUNT(*) FROM findings WHERE project_id = ? AND status != 'resolved' "
        "AND first_seen_run_id IS NOT NULL", (run["project_id"],)).fetchone()[0]
    assert nodes["now"] == open_now


def test_finding_age_counts_only_open_findings(two_runs):
    run = _latest(two_runs)
    age = visuals.build(two_runs, run)["age"]
    open_now = two_runs.execute(
        "SELECT COUNT(*) FROM findings WHERE project_id = ? AND status != 'resolved' "
        "AND first_seen_run_id IS NOT NULL", (run["project_id"],)).fetchone()[0]
    assert age["open"] == open_now
    assert sum(b["count"] for b in age["buckets"]) == open_now
    assert 0 <= age["stale"] <= open_now


def test_the_treemap_and_bubble_cover_the_hosts(two_runs):
    run = _latest(two_runs)
    data = visuals.build(two_runs, run)
    hosts = two_runs.execute("SELECT COUNT(*) FROM host_rollup WHERE run_id = ?",
                             (run["id"],)).fetchone()[0]
    assert data["treemap"]["total_hosts"] == hosts
    assert data["bubble"]["total_hosts"] == hosts
    assert len(data["bubble"]["points"]) == min(hosts, visuals.MAX_BUBBLE_HOSTS)


def test_the_radar_values_are_percentages(two_runs):
    for series in visuals.build(two_runs, _latest(two_runs))["radar"].values():
        for axis in series or []:
            assert axis["value"] is None or 0 <= axis["value"] <= 100, axis


def test_scan_health_and_port_exposure_are_trend_metrics(two_runs):
    run = _latest(two_runs)
    metrics = {r["metric"] for r in two_runs.execute(
        "SELECT DISTINCT metric FROM run_metrics WHERE run_id = ?", (run["id"],))}
    assert {"scan_unanswered_pct", "scan_unresolved_pct",
            "scan_collectors_skipped", "scan_incomplete", "exposed_hosts"} <= metrics
    ports = visuals.build(two_runs, run)["ports"]
    assert ports["available"] is True and ports["rows"]
    assert all(row["hosts"] >= 0 for row in ports["rows"])


def test_a_project_with_no_previous_run_says_so(tmp_path, cfg):
    conn = connect(tmp_path / "one.sqlite")
    migrate(conn)
    rows, fields = _read(FIXTURE)
    only = tmp_path / "only.csv"
    _write(only, rows, fields)
    pipeline.ingest(conn, cfg, only, project="solo", label="only",
                    allow_incomplete=True, allow_drift=True, keep_raw=False)
    data = visuals.build(conn, _latest(conn))
    assert data["previous_run"] is None
    assert data["flow"]["available"] is False
    assert data["radar"]["previous"] is None
    conn.close()


@pytest.fixture()
def api(tmp_path, cfg, two_runs, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    application = create_app(cfg)
    application.config.update(TESTING=True)
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def test_the_visuals_route_answers_and_404s_without_data(api):
    ok = api.get("/api/visuals?project=v")
    assert ok.status_code == 200
    assert "flow" in ok.get_json()
    assert api.get("/api/visuals?project=nowhere").status_code == 404
