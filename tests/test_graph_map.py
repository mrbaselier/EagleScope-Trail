"""The whole-estate connection map (/api/graph/map).

The map is built only from data a scan already stored, so these tests seed that
data directly rather than running dnsx/tlsx, which are not installed here.
"""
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
SHARED_CERT = "ab" * 32


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def seeded(cfg):
    """The sample scan, plus IPs, a reverse-DNS name and a certificate shared by
    two hosts — everything the map draws edges from."""
    conn = connect(cfg.db_path)
    migrate(conn)
    pipeline.ingest(conn, cfg, FIXTURE, project="map-test", label="seed",
                    allow_incomplete=True, allow_drift=True)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    hosts = [r[0] for r in conn.execute(
        "SELECT DISTINCT host FROM endpoints WHERE run_id = ? ORDER BY host LIMIT 3",
        (run_id,))]
    a, b, c = hosts[0], hosts[1], hosts[2]
    # Two hosts on one address, a third on its own.
    conn.execute("UPDATE endpoints SET host_ip = '192.0.2.10' WHERE run_id = ? AND host IN (?, ?)",
                 (run_id, a, b))
    conn.execute("UPDATE endpoints SET host_ip = '192.0.2.20' WHERE run_id = ? AND host = ?",
                 (run_id, c))
    conn.execute("INSERT INTO ip_addresses (run_id, ip, ip_version, ip_sort_key, ptr_primary, ptr_count) "
                 "VALUES (?, '192.0.2.10', 4, '000', 'edge.example.net', 1)", (run_id,))
    conn.execute("INSERT INTO certificates (run_id, cert_sha256, subject_cn) VALUES (?, ?, 'shared.example.com')",
                 (run_id, SHARED_CERT))
    for host in (a, b):
        conn.execute("INSERT INTO cert_observations (run_id, cert_sha256, host, ip, port) "
                     "VALUES (?, ?, ?, '192.0.2.10', 443)", (run_id, SHARED_CERT, host))
    conn.commit()
    conn.close()
    return {"a": a, "b": b, "c": c}


@pytest.fixture()
def client(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def _map(client, **params):
    response = client.get("/api/graph/map", query_string={"project": "map-test", **params})
    assert response.status_code == 200, response.get_json()
    return response.get_json()


def _edges(data, rel):
    return {(e["source"], e["target"]) for e in data["edges"] if e["rel"] == rel}


def test_hosts_on_one_address_meet_at_that_address(client, seeded):
    data = _map(client)
    ip = "ip:192.0.2.10"
    assert ip in {n["id"] for n in data["nodes"]}
    resolves = _edges(data, "resolves_to")
    assert (f"host:{seeded['a']}", ip) in resolves
    assert (f"host:{seeded['b']}", ip) in resolves
    node = next(n for n in data["nodes"] if n["id"] == ip)
    assert node["degree"] == 3  # two hosts in, one reverse-DNS name out


def test_an_address_points_at_its_reverse_dns_name(client, seeded):
    data = _map(client)
    assert ("ip:192.0.2.10", "host:edge.example.net") in _edges(data, "reverse_dns")


def test_a_certificate_shared_by_two_hosts_links_them(client, seeded):
    data = _map(client)
    cert = f"cert:{SHARED_CERT}"
    cert_node = next(n for n in data["nodes"] if n["id"] == cert)
    assert cert_node["label"] == "shared.example.com"
    shares = _edges(data, "shares_cert")
    assert (cert, f"host:{seeded['a']}") in shares
    assert (cert, f"host:{seeded['b']}") in shares


def test_a_certificate_seen_on_one_host_is_not_drawn(client, cfg, seeded):
    conn = connect(cfg.db_path)
    conn.execute("DELETE FROM cert_observations WHERE host = ?", (seeded["b"],))
    conn.commit()
    conn.close()
    data = _map(client)
    assert not any(n["id"] == f"cert:{SHARED_CERT}" for n in data["nodes"])


def test_every_edge_points_at_a_node_on_the_map(client, seeded):
    data = _map(client)
    ids = {n["id"] for n in data["nodes"]}
    for edge in data["edges"]:
        assert edge["source"] in ids and edge["target"] in ids


def test_hosts_carry_their_risk_and_severity(client, seeded):
    data = _map(client)
    host = next(n for n in data["nodes"] if n["id"] == f"host:{seeded['c']}")
    assert host["in_scope"] is True
    assert isinstance(host["risk"], int)


def test_a_large_map_keeps_the_most_important_nodes_and_says_so(client, seeded):
    data = _map(client, limit=10)
    assert data["limit"] == 10
    assert len(data["nodes"]) <= 10
    assert data["truncated"] is True
    assert data["total_nodes"] > 10


def test_the_limit_is_clamped_and_must_be_a_number(client, seeded):
    assert _map(client, limit=999999)["limit"] == 1000
    assert client.get("/api/graph/map", query_string={"project": "map-test", "limit": "many"}).status_code == 400


def test_a_project_with_no_runs_is_a_404(client, seeded):
    assert client.get("/api/graph/map", query_string={"project": "nowhere"}).status_code == 404
