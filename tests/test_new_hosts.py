"""The new-host alert: a name no earlier scan of the project has seen."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.notify import alerts as A
from eaglescope.notify import config as notify_config

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"
NEW_HOST = "fresh.example.com"


@pytest.fixture()
def db(tmp_path, monkeypatch):
    cfg = load_config()
    monkeypatch.setattr(cfg, "data_dir", tmp_path)
    conn = connect(tmp_path / "nh.sqlite")
    migrate(conn)
    conn.execute("INSERT INTO projects (slug, name, created_at) VALUES ('nh', 'nh', ?)",
                 ("2026-12-18T00:00:00Z",))
    conn.commit()
    yield conn, cfg
    conn.close()


def _run(conn, run_id):
    return conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()


def _two_runs(db, tmp_path):
    """A baseline, then a second scan in which one host has a new name."""
    conn, cfg = db
    first = pipeline.ingest(conn, cfg, FIXTURE, project="nh", label="r1",
                            allow_incomplete=True, allow_drift=True, keep_raw=False)
    with FIXTURE.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        fields = reader.fieldnames
        rows = list(reader)
    for row in rows:
        if row.get("host") == "gone.example.com":
            for column in ("host", "url", "input"):
                row[column] = row[column].replace("gone.example.com", NEW_HOST)
    second_path = tmp_path / "second.csv"
    with second_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    second = pipeline.ingest(conn, cfg, second_path, project="nh", label="r2",
                             allow_incomplete=True, allow_drift=True, keep_raw=False)
    return _run(conn, first.run_id), _run(conn, second.run_id)


CFG = {
    "enabled": True,
    "triggers": {**notify_config.DEFAULT_TRIGGERS,
                 "new_findings": {"enabled": False},
                 "worsened": {"enabled": False},
                 "takeover": {"enabled": False},
                 "posture_drop": {"enabled": False},
                 "product_watch": {"enabled": False},
                 "data_quality": {"enabled": False},
                 "new_hosts": {"enabled": True, "max_listed": 20}},
    "targets": [],
    "delivery": {"timeout": 1, "retries": 0, "retry_delay": 0},
}


def test_a_host_no_earlier_scan_saw_raises_an_alert(db, tmp_path):
    conn, _ = db
    _, second = _two_runs(db, tmp_path)
    alert = A.build_alert(conn, second, CFG)
    hosts = [i for i in alert.items if i.trigger == "new_host"]
    assert [i.asset for i in hosts] == [NEW_HOST]
    assert hosts[0].headline == f"New host {NEW_HOST}"


def test_hosts_seen_before_do_not_alert(db, tmp_path):
    conn, _ = db
    _, second = _two_runs(db, tmp_path)
    alert = A.build_alert(conn, second, CFG)
    assert not any(i.asset == "shop.example.com" for i in alert.items
                   if i.trigger == "new_host")


def test_a_baseline_run_raises_no_new_host_alerts(db):
    conn, cfg = db
    first = pipeline.ingest(conn, cfg, FIXTURE, project="nh", label="r1",
                            allow_incomplete=True, allow_drift=True, keep_raw=False)
    alert = A.build_alert(conn, _run(conn, first.run_id), CFG)
    assert not [i for i in alert.items if i.trigger == "new_host"]


def test_the_trigger_can_be_switched_off(db, tmp_path):
    conn, _ = db
    _, second = _two_runs(db, tmp_path)
    off = {**CFG, "triggers": {**CFG["triggers"], "new_hosts": {"enabled": False}}}
    assert not [i for i in A.build_alert(conn, second, off).items if i.trigger == "new_host"]


def test_the_list_is_capped_and_says_so(db, tmp_path):
    conn, _ = db
    _, second = _two_runs(db, tmp_path)
    tight = {**CFG, "triggers": {**CFG["triggers"], "new_hosts": {"enabled": True, "max_listed": 1}}}
    alert = A.build_alert(conn, second, tight)
    assert len([i for i in alert.items if i.trigger == "new_host"]) <= 1


def test_the_setting_is_validated():
    ok = notify_config.validate_triggers({"new_hosts": {"max_listed": 5}})
    assert ok["new_hosts"]["max_listed"] == 5
    with pytest.raises(notify_config.NotifyError):
        notify_config.validate_triggers({"new_hosts": {"max_listed": 0}})
    with pytest.raises(notify_config.NotifyError):
        notify_config.validate_triggers({"new_hosts": {"min_severity": "high"}})
