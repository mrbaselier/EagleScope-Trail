"""API token scopes and the run archive flag."""

from __future__ import annotations

from pathlib import Path

import pytest
from _auth_helpers import ADMIN, bearer_for_admin

from eaglescope import accounts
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


def _client(cfg, monkeypatch, scope):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    conn = connect(cfg.db_path)
    migrate(conn)
    try:
        bearer_for_admin(cfg)
        uid = accounts.user_by_name(conn, ADMIN)["id"]
        token = accounts.create_token(conn, uid, f"t-{scope}", 30, scope)
    finally:
        conn.close()
    c = app.test_client()
    c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    return c


def _ingest(cfg, slug="sc"):
    conn = connect(cfg.db_path)
    migrate(conn)
    try:
        conn.execute("INSERT OR IGNORE INTO projects (slug, name, created_at) VALUES (?, ?, ?)",
                     (slug, slug, "2026-12-17T00:00:00Z"))
        conn.commit()
    finally:
        conn.close()
    conn = connect(cfg.db_path)
    try:
        pipeline.ingest(conn, cfg, FIXTURE, project=slug, label="seed",
                        allow_incomplete=True, allow_drift=True, correlation=None)
        return conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    finally:
        conn.close()


def test_a_read_token_reads_but_writes_nothing(cfg, monkeypatch):
    c = _client(cfg, monkeypatch, "read")
    assert c.get("/api/runs").status_code == 200
    assert c.post("/api/scan", json={}).status_code == 403
    assert c.post("/api/runs/1/archive").status_code == 403


def test_a_scan_token_scans_but_never_reaches_admin_or_credentials(cfg, monkeypatch):
    c = _client(cfg, monkeypatch, "scan")
    assert c.post("/api/projects", json={"name": "New one"}).status_code != 403
    assert c.post("/api/verify/templates", json={}).status_code == 403
    for path in ("/api/tokens", "/api/users", "/api/audit", "/api/settings/ai", "/api/reset"):
        assert c.get(path).status_code == 403, path
    assert c.get("/api/projects/sc/notify").status_code == 403


def test_a_verify_token_starts_checks_but_cannot_change_templates(cfg, monkeypatch):
    c = _client(cfg, monkeypatch, "verify")
    assert c.post("/api/verify/preview", json={}).status_code != 403
    assert c.post("/api/verify/templates", json={}).status_code == 403
    assert c.post("/api/scan", json={}).status_code == 403


def test_a_full_token_keeps_the_users_role(cfg, monkeypatch):
    c = _client(cfg, monkeypatch, "full")
    assert c.get("/api/users").status_code == 200


def test_an_unknown_scope_is_refused(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    try:
        bearer_for_admin(cfg)
        uid = accounts.user_by_name(conn, ADMIN)["id"]
        with pytest.raises(accounts.AccountError, match="scope must be one of"):
            accounts.create_token(conn, uid, "bad", 30, "everything")
    finally:
        conn.close()


def test_an_archived_run_is_hidden_kept_and_never_latest(cfg, monkeypatch):
    run_id = _ingest(cfg)
    c = _client(cfg, monkeypatch, "scan")
    assert c.post(f"/api/runs/{run_id}/archive").status_code == 200
    listed = [r["id"] for r in c.get("/api/runs").get_json()["runs"]]
    assert run_id not in listed
    only = [r["id"] for r in c.get("/api/runs?archived=only").get_json()["runs"]]
    assert run_id in only
    # "latest" skips an archived run, but the run is still reachable by id.
    conn = connect(cfg.db_path)
    try:
        from eaglescope.api._db import resolve_run
        assert resolve_run(conn, "latest", "sc") is None
        assert resolve_run(conn, str(run_id), "sc") is not None
    finally:
        conn.close()
    assert c.post(f"/api/runs/{run_id}/unarchive").status_code == 200
    assert run_id in [r["id"] for r in c.get("/api/runs").get_json()["runs"]]
