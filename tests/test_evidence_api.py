"""Evidence from ingest to the API: components, fingerprints, screenshots, and
the httpx flags a scan is started with."""
from __future__ import annotations

from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.scan import options as opts
from eaglescope.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"
PNG = b"\x89PNG\r\n\x1a\nfake-but-recognisable"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def seeded(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    # A correlation sidecar as a scan would write it: two components from
    # response evidence, and one screenshot written into the evidence folder.
    corr = {
        "schema": 1,
        "components": [
            {"host": "PLACEHOLDER", "port": 443, "kind": "language", "name": "PHP",
             "version": "7.4.3", "source": "response-header", "evidence": "X-Powered-By"},
            {"host": "PLACEHOLDER", "port": 443, "kind": "cms", "name": "WordPress",
             "version": "5.8", "source": "probe:/readme.html", "evidence": "Version 5.8"},
        ],
        "screenshots": {},
    }
    pipeline.ingest(conn, cfg, FIXTURE, project="ev-test", label="seed",
                    allow_incomplete=True, allow_drift=True,
                    correlation=None)
    run_id, run_key = conn.execute(
        "SELECT id, run_key FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    host, port = conn.execute(
        "SELECT host, port FROM endpoints WHERE run_id = ? ORDER BY host LIMIT 1",
        (run_id,)).fetchone()
    conn.close()
    return {"run_id": run_id, "run_key": run_key, "host": host, "port": port, "corr": corr}


@pytest.fixture()
def client(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def _key(conn, run_id, host, port):
    return conn.execute(
        "SELECT endpoint_key FROM endpoints WHERE run_id = ? AND host = ? AND port = ?",
        (run_id, host, port)).fetchone()[0]


def test_the_scan_sidecar_components_reach_the_detail_with_their_sources(cfg, client, seeded):
    conn = connect(cfg.db_path)
    key = _key(conn, seeded["run_id"], seeded["host"], seeded["port"])
    conn.close()
    # Ingest again with the sidecar pointing at this endpoint.
    corr = {**seeded["corr"], "components": [
        {**c, "host": seeded["host"], "port": seeded["port"]} for c in seeded["corr"]["components"]]}
    import json
    path = cfg.data_dir / "corr.json"
    path.write_text(json.dumps(corr))
    conn = connect(cfg.db_path)
    pipeline.ingest(conn, cfg, FIXTURE, project="ev-test", label="second", force=True,
                    allow_incomplete=True, allow_drift=True, correlation=path)
    conn.close()

    conn = connect(cfg.db_path)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    key = _key(conn, run_id, seeded["host"], seeded["port"])
    conn.close()
    # Name the run: two ingests of one file are otherwise indistinguishable as "latest".
    data = client.get(f"/api/endpoints/{key}",
                      query_string={"project": "ev-test", "run": str(run_id)}).get_json()
    names = {(c["name"], c["version"]): c for c in data["components"]}
    assert ("PHP", "7.4.3") in names
    assert "response-header" in names[("PHP", "7.4.3")]["sources"]
    assert ("WordPress", "5.8") in names
    assert data["fingerprints"]["favicon"]["shared_with"] == 0
    assert data["screenshot"] is False


def test_the_tech_list_alone_still_gives_components_without_a_sidecar(cfg, client, seeded):
    conn = connect(cfg.db_path)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    count = conn.execute("SELECT COUNT(*) FROM endpoint_components WHERE run_id = ?",
                         (run_id,)).fetchone()[0]
    conn.close()
    assert count > 0                      # the upload path: httpx-tech only


def test_a_shared_favicon_is_counted_across_endpoints(cfg, client, seeded):
    conn = connect(cfg.db_path)
    run_id = seeded["run_id"]
    rows = conn.execute("SELECT endpoint_key FROM endpoints WHERE run_id = ? LIMIT 2",
                        (run_id,)).fetchall()
    assert len(rows) == 2
    conn.execute("UPDATE endpoints SET favicon_hash = 'h-123' WHERE run_id = ? AND endpoint_key IN (?, ?)",
                 (run_id, rows[0][0], rows[1][0]))
    conn.commit()
    conn.close()
    data = client.get(f"/api/endpoints/{rows[0][0]}", query_string={"project": "ev-test"}).get_json()
    assert data["fingerprints"]["favicon"]["hash"] == "h-123"
    assert data["fingerprints"]["favicon"]["shared_with"] == 1


def test_a_screenshot_is_served_from_the_run_folder_only(cfg, client, seeded):
    run_id, run_key = seeded["run_id"], seeded["run_key"]
    conn = connect(cfg.db_path)
    key = _key(conn, run_id, seeded["host"], seeded["port"])
    shot_rel = "screenshot/host/page.png"
    target = cfg.evidence_dir / run_key / shot_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(PNG)
    conn.execute("UPDATE endpoints SET screenshot_path = ? WHERE run_id = ? AND endpoint_key = ?",
                 (shot_rel, run_id, key))
    conn.commit()
    conn.close()

    response = client.get("/api/evidence/screenshot",
                          query_string={"project": "ev-test", "endpoint": key})
    assert response.status_code == 200
    assert response.mimetype == "image/png"
    assert response.data == PNG


def test_a_stored_path_that_leaves_the_folder_is_refused(cfg, client, seeded):
    run_id = seeded["run_id"]
    secret = cfg.data_dir / "secret.png"
    secret.write_bytes(PNG)
    conn = connect(cfg.db_path)
    key = _key(conn, run_id, seeded["host"], seeded["port"])
    conn.execute("UPDATE endpoints SET screenshot_path = ? WHERE run_id = ? AND endpoint_key = ?",
                 ("../../secret.png", run_id, key))
    conn.commit()
    conn.close()
    response = client.get("/api/evidence/screenshot",
                          query_string={"project": "ev-test", "endpoint": key})
    assert response.status_code == 404


def test_no_screenshot_gives_a_404_not_a_crash(cfg, client, seeded):
    conn = connect(cfg.db_path)
    key = _key(conn, seeded["run_id"], seeded["host"], seeded["port"])
    conn.close()
    response = client.get("/api/evidence/screenshot",
                          query_string={"project": "ev-test", "endpoint": key})
    assert response.status_code == 404


def test_httpx_stores_responses_always_and_screenshots_only_on_request(tmp_path):
    base = opts.parse({"targets": "example.com", "authorised": True})
    argv = opts.httpx_argv("httpx", base, input_path="in", output_path="out",
                           store_dir=str(tmp_path / "evidence"), browser=True)
    assert "-sr" in argv and "-srd" in argv
    assert "-ss" not in argv

    shots = opts.parse({"targets": "example.com", "authorised": True, "screenshots": True})
    argv = opts.httpx_argv("httpx", shots, input_path="in", output_path="out",
                           store_dir=str(tmp_path / "evidence"), browser=True)
    assert "-ss" in argv and "-system-chrome" in argv and "-no-screenshot-full-page" in argv

    no_browser = opts.httpx_argv("httpx", shots, input_path="in", output_path="out",
                                 store_dir=str(tmp_path / "evidence"), browser=False)
    assert "-ss" not in no_browser


def test_both_active_options_are_off_by_default_and_opt_in_by_payload():
    default = opts.parse({"targets": "example.com", "authorised": True})
    assert default.deep_fingerprint is False and default.screenshots is False
    chosen = opts.parse({"targets": "example.com", "authorised": True,
                         "deep_fingerprint": True, "screenshots": True})
    assert chosen.deep_fingerprint is True and chosen.screenshots is True


def test_a_negative_favicon_hash_loses_httpx_spreadsheet_guard():
    from eaglescope.ingest.loader import _unguard_number
    assert _unguard_number("'-77993271") == "-77993271"
    assert _unguard_number("1234") == "1234"
    assert _unguard_number("'abc") == "'abc"
    assert _unguard_number(None) == ""
