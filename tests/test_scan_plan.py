"""The preflight summary: what a scan will do, computed with no network traffic."""
from __future__ import annotations

import socket
import subprocess

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.scan import OptionError, plan
from eaglescope.scan import options as opts
from eaglescope.server import create_app


@pytest.fixture()
def no_network(monkeypatch):
    """Fail the test if the plan touches the network or runs a process."""
    def refuse(*a, **k):
        raise AssertionError("the plan must not touch the network or run a scanner")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


def test_addresses_and_hosts_are_counted_from_the_targets(no_network):
    result = plan.build({"targets": "example.com\n203.0.113.0/28", "authorised": True,
                         "profile": "common"})
    assert result["targets"] == {"domains": 1, "addresses": 16, "ranges": 1, "known_hosts": 17}
    assert result["ports"]["count"] == 11
    assert result["requests"]["probes"] == 17 * 11


def test_domain_discovery_is_flagged_because_it_can_add_hosts(no_network):
    result = plan.build({"targets": "example.com", "authorised": True, "subfinder": True})
    assert result["requests"]["discovery_may_add_hosts"] is True
    names = [s["name"] for s in result["steps"]]
    assert "Find subdomains" in names
    step = next(s for s in result["steps"] if s["name"] == "Find subdomains")
    assert step["touches_targets"] is False and step["third_party"]


def test_standard_level_makes_only_the_probe_as_a_target_contact(no_network):
    result = plan.build({"targets": "example.com", "authorised": True, "subfinder": False,
                         "neighbour_ptr": False})
    assert result["level"] == "standard"
    touching = [s["name"] for s in result["steps"] if s["touches_targets"]]
    # Every scan makes these two contacts, so Standard is not "nothing else".
    assert touching == ["Probe each host", "Certificate check"]
    # The only third party at Standard is the DNS resolver that sees each name.
    assert result["third_parties"] == ["The DNS resolvers you use see each name looked up."]


def test_thorough_adds_a_third_party_but_no_target_contact(no_network):
    result = plan.build({"targets": "example.com", "authorised": True, "subfinder": False,
                         "shodan_internetdb": True})
    assert result["level"] == "thorough"
    shodan = next(s for s in result["steps"] if s["name"].startswith("Shodan"))
    assert shodan["touches_targets"] is False
    assert any("Shodan" in t for t in result["third_parties"])


def test_deep_adds_active_steps_and_a_warning(no_network):
    result = plan.build({"targets": "example.com", "authorised": True, "deep_fingerprint": True,
                         "screenshots": True})
    assert result["level"] == "deep"
    active = {s["name"] for s in result["steps"] if s["touches_targets"]}
    assert {"Probe each host", "Deep fingerprint", "Screenshots"} <= active
    assert any("active checks" in w for w in result["warnings"])


def test_a_missing_authorisation_is_a_warning(no_network):
    result = plan.build({"targets": "example.com", "authorised": False})
    assert result["authorised"] is False
    assert any("authorisation" in w for w in result["warnings"])


def test_more_hosts_than_the_ceiling_says_it_will_pause(no_network, monkeypatch):
    monkeypatch.setattr(opts, "CONFIRM_ABOVE", 3)
    result = plan.build({"targets": "a.example\nb.example\nc.example\nd.example",
                         "authorised": True, "subfinder": False})
    assert result["needs_approval"] is True
    assert any("pauses" in w for w in result["warnings"])


def test_an_invalid_request_is_refused_as_the_scan_refuses_it(no_network):
    with pytest.raises(OptionError):
        plan.build({"targets": "", "authorised": True})


@pytest.fixture()
def client(tmp_path, monkeypatch):
    cfg = load_config()
    monkeypatch.setattr(cfg, "data_dir", tmp_path)
    conn = connect(cfg.db_path)
    migrate(conn)
    conn.close()
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c, cfg


def test_the_preview_route_returns_the_plan_and_creates_nothing(client, no_network):
    c, cfg = client
    res = c.post("/api/scan/preview", json={"targets": "example.com", "authorised": True})
    assert res.status_code == 200
    assert res.get_json()["targets"]["domains"] == 1
    conn = connect(cfg.db_path)
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    conn.close()


def test_the_preview_route_explains_an_invalid_request(client, no_network):
    c, _ = client
    res = c.post("/api/scan/preview", json={"targets": "", "authorised": True})
    assert res.status_code == 400 and "error" in res.get_json()
