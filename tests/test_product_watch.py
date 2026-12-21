"""Product watch alerts: endpoints that newly match a watched product since the
previous run. The software rows are set by hand so each case is known."""
from __future__ import annotations

from pathlib import Path

import pytest

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.notify import alerts as A

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"
DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo-scan.csv"


@pytest.fixture(scope="module")
def cfg():
    return load_config()


@pytest.fixture()
def db(tmp_path, cfg, monkeypatch):
    monkeypatch.setattr(cfg, "data_dir", tmp_path)
    conn = connect(tmp_path / "w.sqlite")
    migrate(conn)
    yield conn
    conn.close()


def _ingest(conn, cfg, path, label):
    return pipeline.ingest(conn, cfg, path, project="watch", label=label,
                           allow_incomplete=True, allow_drift=True, keep_raw=False)


def _endpoints(conn, run_id):
    return [(r["host"], r["port"], r["endpoint_key"]) for r in conn.execute(
        "SELECT host, port, endpoint_key FROM endpoints WHERE run_id = ? "
        "ORDER BY endpoint_key", (run_id,))]


def _set_software(conn, run_id, rows):
    """Replace the run's software rows with exactly these: (host, port, name, version)."""
    conn.execute("DELETE FROM endpoint_components WHERE run_id = ?", (run_id,))
    for host, port, name, version in rows:
        conn.execute(
            "INSERT INTO endpoint_components (run_id, host, port, kind, name, version, sources, evidence) "
            "VALUES (?, ?, ?, 'language', ?, ?, 'probe', '')",
            (run_id, host, port, name, version))
    conn.commit()


def _cfg(watches, **extra):
    spec = {"enabled": True, "watches": watches}
    spec.update(extra)
    return {"triggers": {"product_watch": spec}}


OLD_PHP = [{"name": "Old PHP", "products": ["PHP<8"]}]


@pytest.fixture()
def runs(db, cfg):
    """Run 1 (the earlier one) and run 2, two different scans in one project."""
    first = _ingest(db, cfg, FIXTURE, "w1")
    second = _ingest(db, cfg, DEMO, "w2")
    r1, r2 = first.run_id, second.run_id
    # Order is by the scan's own start time, not by ingest order. Pin it, so run 1
    # is the earlier scan whatever the sample files say.
    db.execute("UPDATE runs SET started_at = '2026-01-01T00:00:00+00:00' WHERE id = ?", (r1,))
    db.execute("UPDATE runs SET started_at = '2026-02-01T00:00:00+00:00' WHERE id = ?", (r2,))
    db.commit()
    ep1 = _endpoints(db, r1)
    ep2 = _endpoints(db, r2)
    return {"r1": r1, "r2": r2, "a": ep1[0], "b": ep2[0], "c": ep2[1] if len(ep2) > 1 else ep2[0]}


def _run(conn, run_id):
    return conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()


def _build(conn, run_id, notify):
    return A.build_alert(conn, _run(conn, run_id), notify)


def test_an_endpoint_that_newly_runs_an_old_php_is_alerted(db, runs):
    a, b = runs["a"], runs["b"]
    _set_software(db, runs["r1"], [(a[0], a[1], "PHP", "8.1.0")])
    _set_software(db, runs["r2"], [(a[0], a[1], "PHP", "8.1.0"), (b[0], b[1], "PHP", "7.4.3")])
    alert = _build(db, runs["r2"], _cfg(OLD_PHP))
    keys = [i.dedup_key for i in alert.items if i.trigger == "product_watch"]
    assert keys == [f"watch:Old PHP:{b[2]}"]
    item = next(i for i in alert.items if i.trigger == "product_watch")
    assert item.asset == b[2]
    assert "now runs PHP<8" in item.headline


def test_an_endpoint_that_already_matched_is_not_alerted_again(db, runs):
    a = runs["a"]
    _set_software(db, runs["r1"], [(a[0], a[1], "PHP", "7.0.0")])
    _set_software(db, runs["r2"], [(a[0], a[1], "PHP", "7.0.0")])
    alert = _build(db, runs["r2"], _cfg(OLD_PHP))
    assert [i for i in alert.items if i.trigger == "product_watch"] == []


def test_no_watches_means_nothing_is_compared(db, runs):
    b = runs["b"]
    _set_software(db, runs["r1"], [])
    _set_software(db, runs["r2"], [(b[0], b[1], "PHP", "7.4.3")])
    alert = _build(db, runs["r2"], _cfg([]))
    assert [i for i in alert.items if i.trigger == "product_watch"] == []
    assert not any("product watch" in s for s in alert.suppressed)


def test_an_earlier_run_without_software_suppresses_the_comparison(db, runs):
    b = runs["b"]
    _set_software(db, runs["r1"], [])
    _set_software(db, runs["r2"], [(b[0], b[1], "PHP", "7.4.3")])
    alert = _build(db, runs["r2"], _cfg(OLD_PHP))
    assert [i for i in alert.items if i.trigger == "product_watch"] == []
    assert any("no software evidence" in s for s in alert.suppressed)


def test_the_first_run_is_a_baseline_so_no_watch_is_compared(db, cfg):
    first = _ingest(db, cfg, FIXTURE, "only")
    alert = _build(db, first.run_id, _cfg(OLD_PHP))
    assert [i for i in alert.items if i.trigger == "product_watch"] == []
    assert any("first run" in s for s in alert.suppressed)


def test_an_invalid_watch_is_reported_not_silently_dropped(db, runs):
    a, b = runs["a"], runs["b"]
    _set_software(db, runs["r1"], [(a[0], a[1], "Nginx", "1.2.3")])
    _set_software(db, runs["r2"], [(b[0], b[1], "PHP", "7.4.3")])
    bad = [{"name": "Broken", "products": ["PHP<<"]}]
    alert = _build(db, runs["r2"], _cfg(bad))
    assert any("Broken" in s and "invalid query" in s for s in alert.suppressed)


def test_a_watch_with_no_products_is_ignored(db, runs):
    b = runs["b"]
    _set_software(db, runs["r1"], [])
    _set_software(db, runs["r2"], [(b[0], b[1], "PHP", "7.4.3")])
    alert = _build(db, runs["r2"], _cfg([{"name": "Empty", "products": []}]))
    assert [i for i in alert.items if i.trigger == "product_watch"] == []


def test_a_new_project_watches_nothing():
    from eaglescope.notify import config

    assert config.DEFAULT_TRIGGERS["product_watch"]["watches"] == []
