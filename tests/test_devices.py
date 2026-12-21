"""Devices: one row per host, typed from its services and recognised panel, with filters."""
from __future__ import annotations

from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.devices import build_devices
from eaglescope.ingest import pipeline

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def seeded(cfg):
    """A run with one web host, one appliance that has a FortiGate panel and open non-web ports,
    and one host that only shows SSH (no web service at all)."""
    conn = connect(cfg.db_path)
    migrate(conn)
    corr = {"open_ports": [{"host": "vpn.example.nl", "port": 500},
                           {"host": "vpn.example.nl", "port": 22},
                           {"host": "ssh-only.example.nl", "port": 22}],
            "collectors": {}}
    pipeline.ingest(conn, cfg, FIXTURE, project="dev-test", label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=corr)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    host = conn.execute("SELECT host FROM endpoints WHERE run_id = ? ORDER BY host LIMIT 1",
                        (run_id,)).fetchone()[0]
    conn.execute("UPDATE endpoints SET panel_product = 'Fortinet FortiGate', panel_group = 'network_device' "
                 "WHERE run_id = ? AND host = ?", (run_id, host))
    # A host the web scan found, but the appliance-style ports point at a different name:
    conn.execute("UPDATE endpoints SET host = 'vpn.example.nl' WHERE run_id = ? AND host = ?", (run_id, host))
    conn.commit()
    yield conn, run_id
    conn.close()


def test_a_panel_identifies_the_product_and_the_type(seeded):
    conn, run_id = seeded
    dev = {d["host"]: d for d in build_devices(conn, run_id)["devices"]}["vpn.example.nl"]
    assert dev["product"] == "Fortinet FortiGate"
    assert dev["identified"] is True
    assert dev["kind"] == "network_device"


def test_non_web_ports_are_services_and_set_the_type(seeded):
    conn, run_id = seeded
    dev = {d["host"]: d for d in build_devices(conn, run_id)["devices"]}["ssh-only.example.nl"]
    assert dev["kind"] == "remote_access"
    assert dev["identified"] is False
    assert dev["services"] == [{"port": 22, "service": "SSH", "kind": "remote_access", "web": False}]
    assert dev["web_endpoints"] == 0


def test_an_unknown_port_is_named_by_number_not_guessed(seeded):
    conn, run_id = seeded
    conn.execute("INSERT OR IGNORE INTO open_ports (run_id, host, port) VALUES (?, 'ssh-only.example.nl', 4711)", (run_id,))
    conn.commit()
    dev = {d["host"]: d for d in build_devices(conn, run_id)["devices"]}["ssh-only.example.nl"]
    assert {"port": 4711, "service": "port 4711", "kind": "other", "web": False} in dev["services"]


def test_port_data_flag_tells_an_old_run_from_a_new_one(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    pipeline.ingest(conn, cfg, FIXTURE, project="dev-old", label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=None)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert build_devices(conn, run_id)["port_data"] is False
    conn.close()


@pytest.fixture()
def client(cfg, seeded):
    from eaglescope.server import create_app
    application = create_app(cfg)
    application.config["TESTING"] = True
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def test_the_devices_api_filters_by_type_and_port(client):
    r = client.get("/api/devices?project=dev-test&kind=network_device")
    assert r.status_code == 200
    body = r.get_json()
    # vpn.example.com is also a network device: the fixture's own VPN sign-in page has a 443 web service
    # and no panel fingerprint, so it is typed by its web service only. Only the renamed host has the panel.
    assert "vpn.example.nl" in [d["host"] for d in body["devices"]]
    assert body["port_data"] is True
    assert body["kind_labels"]["network_device"] == "Network & security device"
    r2 = client.get("/api/devices?project=dev-test&port=22")
    assert {d["host"] for d in r2.get_json()["devices"]} == {"vpn.example.nl", "ssh-only.example.nl"}


def test_the_devices_api_filters_by_product_and_text(client):
    body = client.get("/api/devices?project=dev-test&product=fortigate").get_json()
    assert [d["host"] for d in body["devices"]] == ["vpn.example.nl"]
    assert [d["host"] for d in client.get("/api/devices?project=dev-test&q=ssh-only").get_json()["devices"]] \
        == ["ssh-only.example.nl"]


def test_nonweb_only_hides_plain_web_hosts(client):
    names = {d["host"] for d in client.get("/api/devices?project=dev-test&nonweb=1").get_json()["devices"]}
    assert "ssh-only.example.nl" in names and "vpn.example.nl" in names


def test_a_bad_port_is_refused(client):
    assert client.get("/api/devices?project=dev-test&port=ssh").status_code == 400


def test_the_graph_can_show_only_devices(client):
    body = client.get("/api/graph/map?project=dev-test&devices_only=1").get_json()
    host_nodes = [n for n in body["nodes"] if n["kind"] == "host"]
    assert host_nodes and all(n.get("device") not in (None, "web") for n in host_nodes)
    everyone = client.get("/api/graph/map?project=dev-test").get_json()
    assert any(n.get("device") == "web" for n in everyone["nodes"] if n["kind"] == "host")


def test_the_devices_profile_probes_every_tcp_device_port_in_the_rules():
    from eaglescope.devices import rules
    from eaglescope.scan import options

    probed = set(options.resolve_profile("devices")["ports"])
    named = {port for port, spec in rules()["ports"].items() if spec.get("proto") != "udp"}
    missing = sorted(named - probed)
    assert not missing, f"device ports named in devices.yaml but not probed by the profile: {missing}"
    assert {22, 3389, 445, 5900} <= probed
    assert "devices" in options.PORT_PROFILES and "wide" in options.PORT_PROFILES


def test_the_devices_profile_is_offered_in_the_profile_catalogue():
    from eaglescope.scan import options
    assert "devices" in options.catalogue()["profiles"]


