"""The screenshot gallery's API: only endpoints with a picture, riskiest first, with
paging and a filter, and the image route it links to."""

from __future__ import annotations

from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"
PROJECT = "gal"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def seeded(cfg):
    """The sample scan, with screenshots recorded for three endpoints."""
    conn = connect(cfg.db_path)
    migrate(conn)
    conn.execute("INSERT INTO projects (slug, name, created_at) VALUES (?, ?, ?)",
                 (PROJECT, PROJECT, "2026-12-18T00:00:00Z"))
    conn.commit()
    pipeline.ingest(conn, cfg, FIXTURE, project=PROJECT, label="seed",
                    allow_incomplete=True, allow_drift=True)
    shots = conn.execute(
        "SELECT endpoint_key, host, port, risk_score FROM endpoints ORDER BY risk_score DESC, host"
    ).fetchall()
    # Three endpoints get a picture. The path is only a marker here; the image
    # route is exercised separately.
    picked = [shots[0], shots[-1], shots[len(shots) // 2]]
    for row in picked:
        conn.execute("UPDATE endpoints SET screenshot_path = ? WHERE endpoint_key = ?",
                     ("shots/one.png", row["endpoint_key"]))
    conn.commit()
    conn.close()
    return picked


@pytest.fixture()
def client(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def test_the_gallery_lists_only_endpoints_with_a_screenshot(seeded, client):
    res = client.get("/api/gallery", query_string={"project": PROJECT})
    body = res.get_json()
    assert res.status_code == 200
    assert body["total"] == 3
    assert body["all"] > body["total"]
    assert {i["endpoint_key"] for i in body["items"]} == {r["endpoint_key"] for r in seeded}


def test_the_gallery_is_riskiest_first(seeded, client):
    items = client.get("/api/gallery", query_string={"project": PROJECT}).get_json()["items"]
    scores = [(-1 if i["risk_score"] is None else i["risk_score"]) for i in items]
    assert scores == sorted(scores, reverse=True)


def test_each_card_carries_what_its_thumbnail_needs(seeded, client):
    items = client.get("/api/gallery", query_string={"project": PROJECT}).get_json()["items"]
    for item in items:
        assert {"endpoint_key", "host", "port", "status_code", "title",
                "risk_score", "risk_band"} <= set(item)


def test_paging_returns_the_rest(seeded, client):
    first = client.get("/api/gallery", query_string={"project": PROJECT, "limit": 2}).get_json()
    second = client.get("/api/gallery",
                        query_string={"project": PROJECT, "limit": 2, "offset": 2}).get_json()
    assert len(first["items"]) == 2 and len(second["items"]) == 1
    keys = [i["endpoint_key"] for i in first["items"] + second["items"]]
    assert len(set(keys)) == 3


def test_the_filter_matches_host_or_title(seeded, client):
    everything = client.get("/api/gallery", query_string={"project": PROJECT}).get_json()
    host = everything["items"][0]["host"]
    hit = client.get("/api/gallery", query_string={"project": PROJECT, "q": host.split(".")[0]})
    assert any(i["host"] == host for i in hit.get_json()["items"])
    miss = client.get("/api/gallery", query_string={"project": PROJECT, "q": "no-such-thing-zz"})
    assert miss.get_json()["total"] == 0


def test_bad_paging_numbers_are_refused(seeded, client):
    res = client.get("/api/gallery", query_string={"project": PROJECT, "limit": "many"})
    assert res.status_code == 400


def test_the_image_route_serves_the_gallery_link(seeded, client, cfg):
    """A card's picture comes from the existing screenshot route. A missing file is a 404,
    never a path error."""
    key = seeded[0]["endpoint_key"]
    res = client.get("/api/evidence/screenshot", query_string={"project": PROJECT,
                                                                 "endpoint": key})
    assert res.status_code == 404
