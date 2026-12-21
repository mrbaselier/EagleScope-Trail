"""Passive discovery: neighbour reverse DNS and Shodan InternetDB.

The runner tests use a fake dnsx on PATH, so nothing touches the network.
InternetDB is tested through its injectable fetch and by patching the lookup.
"""
from __future__ import annotations

import os

import pytest

from eaglescope.ingest import correlate
from eaglescope.scan import discovery, runner
from eaglescope.scan import options as opts

# ── pure helpers ───────────────────────────────────────────────────────────

def test_neighbours_are_the_rest_of_the_known_slash_24():
    out = discovery.neighbour_candidates(["10.0.0.5", "10.0.0.9"])
    assert len(out) == 252                      # 254 usable minus the 2 known
    assert "10.0.0.5" not in out and "10.0.0.9" not in out
    assert "10.0.0.0" not in out and "10.0.0.255" not in out


def test_busiest_block_is_queried_first_and_the_cap_holds():
    out = discovery.neighbour_candidates(
        ["10.0.1.1", "10.0.0.1", "10.0.0.2"], limit=10)
    assert len(out) == 10
    assert all(ip.startswith("10.0.0.") for ip in out)


def test_ipv6_addresses_have_no_neighbour_sweep():
    assert discovery.neighbour_candidates(["2001:db8::1"]) == []


def test_only_the_scans_own_domains_are_in_scope():
    assert discovery.in_scope("mail.example.com", ["example.com"])
    assert discovery.in_scope("example.com.", ["example.com"])
    assert discovery.in_scope("A.Example.COM", ["example.com"])
    assert not discovery.in_scope("notexample.com", ["example.com"])
    assert not discovery.in_scope("example.com.evil.net", ["example.com"])


def test_internetdb_parses_and_dedupes_its_answer():
    body = ('{"ip": "203.0.113.10", "ports": [443, 80, 443], '
            '"hostnames": ["Old.Example.com.", "old.example.com"], '
            '"vulns": ["CVE-2020-1"], "tags": [], "cpes": []}')
    data = discovery.internetdb_lookup("203.0.113.10", fetch=lambda url: body)
    assert data["ports"] == [80, 443]
    assert data["hostnames"] == ["old.example.com"]
    assert data["vulns"] == ["CVE-2020-1"]


def test_internetdb_not_indexed_is_none_not_an_error():
    assert discovery.internetdb_lookup("203.0.113.10", fetch=lambda url: None) is None


def test_internetdb_builds_the_url_from_a_validated_address():
    seen = []
    discovery.internetdb_lookup("2001:DB8::1", fetch=lambda url: seen.append(url) or None)
    assert seen == ["https://internetdb.shodan.io/2001:db8::1"]


def test_internetdb_refuses_anything_that_is_not_an_address():
    with pytest.raises(discovery.DiscoveryError):
        discovery.internetdb_lookup("example.com/../x", fetch=lambda url: None)


def test_internetdb_non_json_is_an_error():
    with pytest.raises(discovery.DiscoveryError):
        discovery.internetdb_lookup("203.0.113.10", fetch=lambda url: "<html>")


# ── options ────────────────────────────────────────────────────────────────

def test_shodan_is_opt_in_and_neighbours_are_on_by_default():
    default = opts.parse({"domains": ["example.com"], "authorised": True})
    assert default.shodan_internetdb is False
    assert default.neighbour_ptr is True
    chosen = opts.parse({"domains": ["example.com"], "authorised": True,
                         "shodan_internetdb": True, "neighbour_ptr": False})
    assert chosen.shodan_internetdb is True
    assert chosen.neighbour_ptr is False


# ── runner, with a fake dnsx ──────────────────────────────────────────────

_FAKE_DNSX = """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
path = args[args.index("-l") + 1]
items = [line.strip() for line in open(path, encoding="utf-8") if line.strip()]
PTR = {"203.0.113.11": "mail.example.com",
       "203.0.113.12": "stranger.other.net",
       "203.0.113.20": "mail.example.com"}
if "-ptr" in args:
    for ip in items:
        if ip in PTR:
            print(json.dumps({"host": ip, "ptr": [PTR[ip] + "."]}))
else:
    for name in items:
        if name == "example.com":
            print(json.dumps({"host": name, "a": ["203.0.113.10"]}))
"""


@pytest.fixture
def fake_dnsx(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "dnsx"
    script.write_text(_FAKE_DNSX, encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    work = tmp_path / "work"
    work.mkdir()
    return work


def _run(options):
    return runner.ScanRun(options, workdir=None)


def test_neighbour_names_in_scope_are_probed_and_bystanders_are_not(fake_dnsx):
    options = opts.parse({"domains": ["example.com"], "ips": ["203.0.113.10"],
                          "subfinder": False, "authorised": True})
    run = _run(options)
    hosts = run._resolve_targets(fake_dnsx)
    assert "mail.example.com" in hosts
    assert hosts.count("mail.example.com") == 1          # two IPs, one name
    assert "stranger.other.net" not in hosts             # someone else's
    assert not any(h.startswith("203.0.113.1") and h != "203.0.113.10" for h in hosts)
    bystander = [n for n in run._neighbours if n["ptr"] == "stranger.other.net"]
    assert bystander and bystander[0]["in_scope"] is False
    assert run._discovery["neighbour_ptr"]["ran"] is True


def test_turning_the_neighbour_sweep_off_asks_nothing_of_dns(fake_dnsx):
    options = opts.parse({"domains": ["example.com"], "ips": ["203.0.113.10"],
                          "subfinder": False, "neighbour_ptr": False,
                          "authorised": True})
    run = _run(options)
    hosts = run._resolve_targets(fake_dnsx)
    assert "mail.example.com" not in hosts
    assert run._neighbours == []
    assert "turned off" in run._discovery["neighbour_ptr"]["skip_reason"]


def test_shodan_is_asked_only_about_our_own_addresses(fake_dnsx, monkeypatch):
    asked = []

    def fake_lookup(ip, **_):
        asked.append(ip)
        if ip == "203.0.113.10":
            return {"ports": [443], "hostnames": ["old.example.com", "elsewhere.net"],
                    "vulns": ["CVE-2020-1"], "tags": [], "cpes": []}
        return None

    monkeypatch.setattr(discovery, "internetdb_lookup", fake_lookup)
    options = opts.parse({"domains": ["example.com"], "ips": ["203.0.113.10"],
                          "subfinder": False, "neighbour_ptr": False,
                          "shodan_internetdb": True, "authorised": True})
    run = _run(options)
    hosts = run._resolve_targets(fake_dnsx)
    assert asked == ["203.0.113.10"]                     # no neighbours sent
    assert "old.example.com" in hosts                    # in scope: probed
    assert "elsewhere.net" not in hosts                  # not ours: not probed
    assert run._shodan["203.0.113.10"]["ports"] == [443]


def test_shodan_off_by_default_sends_nothing(fake_dnsx, monkeypatch):
    def boom(ip, **_):
        raise AssertionError("InternetDB must not be called when opt-in is off")

    monkeypatch.setattr(discovery, "internetdb_lookup", boom)
    options = opts.parse({"domains": ["example.com"], "ips": ["203.0.113.10"],
                          "subfinder": False, "authorised": True})
    run = _run(options)
    run._resolve_targets(fake_dnsx)
    assert run._shodan == {}


# ── ingest: one row per address and per name ─────────────────────────────

def test_a_name_found_twice_is_one_dns_row_and_bystanders_stay_off_the_dns_table():
    corr = correlate.Correlation(
        ptr=[{"host": "203.0.113.11", "ptr": ["mail.example.com"]}],
        neighbours=[
            {"ip": "203.0.113.11", "ptr": "mail.example.com", "in_scope": True},
            {"ip": "203.0.113.12", "ptr": "stranger.other.net", "in_scope": False},
        ],
        shodan={"203.0.113.12": {"ports": [22], "hostnames": [], "vulns": [],
                                 "tags": [], "cpes": []}},
    )
    ent = correlate.build_entities(corr, our_domains={"example.com"})
    ptr_rows = [r for r in ent.dns_records if r["record_type"] == "PTR"]
    assert [(r["name"], r["value"]) for r in ptr_rows] == [("mail.example.com", "203.0.113.11")]
    assert all(r["name"] != "stranger.other.net" for r in ent.dns_records)

    ips = {ip["ip"]: ip for ip in ent.ip_addresses}
    assert len(ips) == len(ent.ip_addresses)            # one row per address
    stranger = ips["203.0.113.12"]
    assert stranger["discovered_via"] == "shodan+neighbour_ptr"
    assert stranger["extra"]["neighbour_names"] == ["stranger.other.net"]
    assert stranger["extra"]["shodan"]["ports"] == [22]
    assert ips["203.0.113.11"]["discovered_via"] == "dnsx+neighbour_ptr"
