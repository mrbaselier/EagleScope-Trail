"""CISA KEV: the local copy, the exact-name matching, and the rules it feeds."""
from __future__ import annotations

import json

import pytest
from test_scoring import base  # tests/ is on the path under pytest

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.intel import kev
from eaglescope.scoring import engine
from eaglescope.scoring.rules import load_ruleset


def feed(*items, version="2026.01.01"):
    return json.dumps({
        "catalogVersion": version, "dateReleased": "2026-01-01T00:00:00Z",
        "vulnerabilities": list(items),
    })


def entry(cve, vendor="Acme", product="Widget", name="", ransomware="Unknown", added="2025-01-02"):
    return {"cveID": cve, "vendorProject": vendor, "product": product,
            "vulnerabilityName": name, "dateAdded": added, "dueDate": "2025-02-02",
            "knownRansomwareCampaignUse": ransomware}


@pytest.fixture()
def conn(tmp_path):
    db = connect(tmp_path / "t.sqlite")
    migrate(db)
    yield db
    db.close()


@pytest.fixture(scope="module")
def ruleset():
    return load_ruleset(load_config().config_dir)


# ── Parsing and sync ────────────────────────────────────────────────────────

def test_parse_keeps_valid_cves_once_and_drops_the_rest():
    text = feed(entry("CVE-2024-4577", product="PHP"), entry("CVE-2024-4577", product="PHP"),
                entry("not-a-cve"), {"cveID": "CVE-2021-1"}, "junk")
    parsed = kev.parse(text)
    assert [e["cve_id"] for e in parsed["entries"]] == ["CVE-2024-4577"]


def test_parse_reads_ransomware_use_as_a_flag():
    parsed = kev.parse(feed(entry("CVE-2021-44228", ransomware="Known")))
    assert parsed["entries"][0]["ransomware"] is True


@pytest.mark.parametrize("text", ["not json", "{}", json.dumps({"vulnerabilities": []})])
def test_parse_refuses_what_is_not_a_catalogue(text):
    with pytest.raises(kev.KevError):
        kev.parse(text)


def test_fetch_refuses_plain_http():
    with pytest.raises(kev.KevError, match="HTTPS"):
        kev.fetch("http://example.com/feed.json")


def test_sync_replaces_the_whole_copy(conn):
    kev.sync(conn, feed(entry("CVE-2020-0001"), entry("CVE-2020-0002")), source="file")
    kev.sync(conn, feed(entry("CVE-2020-0003"), version="2026.02.01"), source="file")
    rows = [r[0] for r in conn.execute("SELECT cve_id FROM kev_catalog ORDER BY cve_id")]
    assert rows == ["CVE-2020-0003"], "a CVE CISA removed must disappear here too"
    info = kev.status(conn)
    assert info["count"] == 1 and info["catalog_version"] == "2026.02.01"


def test_a_bad_feed_leaves_the_old_copy_in_place(conn):
    kev.sync(conn, feed(entry("CVE-2020-0001")), source="file")
    with pytest.raises(kev.KevError):
        kev.sync(conn, "not json", source="file")
    assert kev.status(conn)["count"] == 1


# ── Matching ────────────────────────────────────────────────────────────────

def _matches(conn, record):
    kev.sync(conn, feed(
        entry("CVE-2017-1000353", vendor="Jenkins", product="Jenkins"),
        entry("CVE-2024-23897", vendor="Jenkins", product="Jenkins Command Line Interface (CLI)"),
        entry("CVE-2024-4577", vendor="PHP Group", product="PHP", ransomware="Known"),
        entry("CVE-2099-0001", vendor="Acme", product="Multiple Products"),
    ), source="file")
    out = dict(record)
    kev.derive(out, kev.load_index(conn))
    return out


def test_a_product_name_matches_the_entry_for_that_product(conn):
    out = _matches(conn, base(tech_names=["Jenkins"]))
    assert out["kev_cves"] == ["CVE-2017-1000353"]


def test_a_longer_product_name_does_not_match_a_shorter_entry(conn):
    out = _matches(conn, base(tech_names=["Jenkins Command Line"]))
    assert out["kev_count"] == 0, "exact matches only, so a loose name cannot pull in others"


def test_vendor_and_product_match_a_detected_name(conn):
    out = _matches(conn, base(tech_names=["PHP"]))
    assert "CVE-2024-4577" in out["kev_cves"]
    assert out["kev_grade"] == "ransomware"


def test_generic_product_names_never_match(conn):
    out = _matches(conn, base(tech_names=["Multiple Products"]))
    assert out["kev_count"] == 0


def test_cpe_products_match_on_their_product_part(conn):
    out = _matches(conn, base(cpe_products=["jenkins:jenkins"]))
    assert out["kev_cves"] == ["CVE-2017-1000353"]


def test_no_index_means_no_matches(conn):
    record = base(tech_names=["Jenkins"])
    kev.derive(record, {})
    assert record["kev_count"] == 0 and record["kev_grade"] == "" and record["kev_summary"] == ""


def test_summary_lists_five_and_counts_the_rest(conn):
    items = [entry(f"CVE-2020-{n:04d}", vendor="Acme", product="Widget", added=f"2020-01-{n:02d}")
             for n in range(1, 8)]
    kev.sync(conn, feed(*items), source="file")
    record = base(tech_names=["Widget"])
    kev.derive(record, kev.load_index(conn))
    assert record["kev_count"] == 7
    assert record["kev_summary"].endswith("; and 2 more")
    assert record["kev_cves"][0] == "CVE-2020-0007", "newest first"


# ── The rules ───────────────────────────────────────────────────────────────

def test_a_listed_product_scores_in_the_known_exploitation_bucket(ruleset):
    record = base(kev_count=1, kev_grade="listed", kev_summary="CVE-2017-1000353 (Jenkins)")
    result = engine.score_record(record, ruleset)
    assert result.buckets.get("known_exploitation") == 8, "product-only, so it weighs less"
    assert result.buckets.get("exposure", 0) == 0


def test_a_ransomware_product_scores_more_and_is_critical(ruleset):
    record = base(kev_count=1, kev_grade="ransomware", kev_summary="CVE-2024-4577 (PHP)")
    result = engine.score_record(record, ruleset)
    assert result.buckets.get("known_exploitation") == 14
    assert result.worst_severity == "high"


def test_a_version_in_a_vulnerable_range_is_the_strongest_signal(ruleset):
    record = base(kev_count=1, kev_affected_count=1, kev_affected=["CVE-2024-4577"],
                  kev_grade="", kev_summary="CVE-2024-4577 (PHP, in a vulnerable range)")
    result = engine.score_record(record, ruleset)
    assert result.buckets.get("known_exploitation") == 20
    assert result.worst_severity == "critical"
    affected = [c for c in result.contributions if c.rule_id == "KEV_AFFECTED"]
    assert affected and affected[0].confidence == "probable"


def test_no_match_scores_nothing_in_the_bucket(ruleset):
    result = engine.score_record(base(kev_count=0, kev_grade=""), ruleset)
    assert result.buckets.get("known_exploitation", 0) == 0


def test_the_bucket_caps_match_the_rules_file(ruleset):
    caps = {name: b["cap"] if isinstance(b, dict) else b.cap for name, b in ruleset.buckets.items()}
    assert caps["exposure"] == 30 and caps["hygiene"] == 25 and caps["sensitivity"] == 25
    assert caps["known_exploitation"] == 20
    assert sum(caps.values()) == 100, "the caps must still add up to the 0-100 scale"


def test_a_banner_and_a_kev_match_share_a_family(ruleset):
    record = base(vuln_family_count=1, vuln_worst_severity="high",
                  vuln_summary="Jenkins", kev_count=1, kev_grade="listed",
                  kev_summary="CVE-2017-1000353 (Jenkins)")
    result = engine.score_record(record, ruleset)
    fired = {c.rule_id: c for c in result.contributions}
    assert "KEV_LISTED" in fired and "SUSPECTED_VULN_FAMILY" in fired
    assert {fired["KEV_LISTED"].family, fired["SUSPECTED_VULN_FAMILY"].family} == {"vuln"}
    smaller = min(fired.values(), key=lambda c: c.points_applied)
    larger = max(fired.values(), key=lambda c: c.points_applied)
    assert smaller.points_applied < larger.points_raw, \
        "the sibling in a family counts at a fraction, so the two do not simply add"


# ── CLI ─────────────────────────────────────────────────────────────────────

def test_cli_sync_from_a_file_then_status(tmp_path, capsys):
    from eaglescope.cli import main

    path = tmp_path / "kev.json"
    path.write_text(feed(entry("CVE-2020-0001")), encoding="utf-8")
    assert main(["--data", str(tmp_path / "data"), "kev", "sync", "--file", str(path)]) == 0
    assert main(["--data", str(tmp_path / "data"), "kev", "status"]) == 0
    out = capsys.readouterr().out
    assert "1 CVEs" in out and "2026.01.01" in out


def test_cli_status_before_any_sync(tmp_path, capsys):
    from eaglescope.cli import main

    assert main(["--data", str(tmp_path / "data"), "kev", "status"]) == 0
    assert "not loaded" in capsys.readouterr().out


# ── NVD version ranges ──────────────────────────────────────────────────────

def php_rows():
    return [
        {"vendor": "php", "product": "php", "exact_version": "", "start_incl": "8.1.0",
         "start_excl": "", "end_incl": "", "end_excl": "8.1.29", "any_version": False},
        {"vendor": "php", "product": "php", "exact_version": "", "start_incl": "8.2.0",
         "start_excl": "", "end_incl": "", "end_excl": "8.2.20", "any_version": False},
    ]


@pytest.mark.parametrize("version, expected", [
    ("8.1.2", "affected"), ("8.2.19", "affected"),
    ("8.1.29", "not_affected"), ("8.0.9", "not_affected"), ("8.3.0", "not_affected"),
    ("", "unknown"), ("latest", "unknown"),
])
def test_version_status_checks_the_ranges(version, expected):
    assert kev.version_status(php_rows(), version) == expected


def test_no_ranges_for_a_product_is_unknown_not_clean():
    assert kev.version_status([], "8.1.2") == "unknown"


def test_exact_version_and_any_version_rows():
    exact = [{"vendor": "a", "product": "b", "exact_version": "1.2.3", "start_incl": "",
              "start_excl": "", "end_incl": "", "end_excl": "", "any_version": False}]
    anything = [{"vendor": "a", "product": "b", "exact_version": "", "start_incl": "",
                 "start_excl": "", "end_incl": "", "end_excl": "", "any_version": True}]
    assert kev.version_status(exact, "1.2.3") == "affected"
    assert kev.version_status(exact, "1.2.4") == "not_affected"
    assert kev.version_status(anything, "9.9") == "affected"


def test_nvd_rows_keep_only_vulnerable_entries_with_a_version_story():
    cve = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "8.1.0", "versionEndExcluding": "8.1.29"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:jenkins:jenkins:2.300:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:gadget:-:*:*:*:*:*:*:*"},
    ]}]}]}
    rows = kev.nvd_rows(cve)
    got = [(r["product"], r["exact_version"], r["start_incl"], r["end_excl"], r["any_version"]) for r in rows]
    assert got == [
        ("php", "", "8.1.0", "8.1.29", False),
        ("jenkins", "2.300", "", "", False),
        ("widget", "", "", "", True),
    ]


def test_derive_separates_affected_from_product_only(conn):
    kev.sync(conn, feed(entry("CVE-2024-4577", vendor="PHP Group", product="PHP", ransomware="Known",
                              name="PHP CGI"),
                        entry("CVE-2099-0002", vendor="PHP Group", product="PHP", name="Other")),
             source="file")
    conn.execute("INSERT INTO kev_ranges (cve_id, vendor, product, start_incl, end_excl)"
                 " VALUES ('CVE-2024-4577', 'php', 'php', '8.1.0', '8.1.29')")
    index = kev.load_index(conn)

    in_range = base(tech_names=["PHP"], tech_versions={"PHP": "8.1.2"})
    kev.derive(in_range, index)
    assert in_range["kev_affected"] == ["CVE-2024-4577"]
    assert in_range["kev_affected_count"] == 1
    assert "CVE-2099-0002" in in_range["kev_cves"], "a CVE with no ranges stays product-only"
    assert in_range["kev_grade"] == "listed", "the product-only rules count only unverified matches"
    assert "in a vulnerable range" in in_range["kev_summary"]

    out_range = base(tech_names=["PHP"], tech_versions={"PHP": "8.1.40"})
    kev.derive(out_range, index)
    assert out_range["kev_affected_count"] == 0
    assert "CVE-2024-4577" not in out_range["kev_cves"], "a version outside the ranges is not a finding"
    assert out_range["kev_out_of_range"] == 1
    assert "not counted" in out_range["kev_summary"]

    no_version = base(tech_names=["PHP"])
    kev.derive(no_version, index)
    assert "CVE-2024-4577" in no_version["kev_cves"]
    assert no_version["kev_affected_count"] == 0
    assert no_version["kev_grade"] == "ransomware"


def test_the_version_comes_from_the_web_server_too(conn):
    kev.sync(conn, feed(entry("CVE-2021-41773", vendor="Apache", product="HTTP Server")), source="file")
    conn.execute("INSERT INTO kev_ranges (cve_id, vendor, product, start_incl, end_incl)"
                 " VALUES ('CVE-2021-41773', 'apache', 'http_server', '2.4.49', '2.4.49')")
    record = base(webserver_family="Apache HTTP Server", webserver_version="2.4.49")
    kev.derive(record, kev.load_index(conn))
    assert record["kev_affected"] == ["CVE-2021-41773"]


def test_sync_ranges_is_resumable_and_records_failures(conn):
    kev.sync(conn, feed(entry("CVE-2020-0001"), entry("CVE-2020-0002"), entry("CVE-2020-0003")),
             source="file")
    calls = []

    def fake(cve, **_):
        calls.append(cve)
        if cve == "CVE-2020-0002":
            raise kev.KevError("NVD did not answer")
        if cve == "CVE-2020-0003":
            return {"vulnerabilities": []}
        match = {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "2.0"}
        cve_json = {"configurations": [{"nodes": [{"cpeMatch": [match]}]}]}
        return {"vulnerabilities": [{"cve": cve_json}]}

    first = kev.sync_ranges(conn, fetch=fake, sleeper=lambda _s: None)
    assert first == {"looked_up": 2, "with_ranges": 1, "not_found": 1, "failed": 1}
    # The failed one is not recorded, so the next run tries it again.
    second = kev.sync_ranges(conn, fetch=fake, sleeper=lambda _s: None)
    assert second == {"looked_up": 0, "with_ranges": 0, "not_found": 0, "failed": 1}
    assert calls[-1] == "CVE-2020-0002", "only the CVE that was never stored is asked again"
    assert kev.ranges_status(conn) == {"listed": 3, "looked_up": 2, "with_ranges": 1}


def test_a_range_for_another_product_does_not_decide_this_one(conn):
    kev.sync(conn, feed(entry("CVE-2024-38813", vendor="VMware", product="vCenter Server")), source="file")
    conn.execute("INSERT INTO kev_ranges (cve_id, vendor, product, end_excl)"
                 " VALUES ('CVE-2024-38813', 'vmware', 'esxi', '8.0.3')")
    record = base(tech_names=["vCenter Server"], tech_versions={"vCenter Server": "7.0"})
    kev.derive(record, kev.load_index(conn))
    assert record["kev_unverified_count"] == 1, "no rows for vCenter, so the version is unknown"
    assert record["kev_affected_count"] == 0


def test_sync_ranges_can_look_up_named_cves_only(conn):
    kev.sync(conn, feed(entry("CVE-2020-0001"), entry("CVE-2020-0002"), entry("CVE-2020-0003")),
             source="file")
    asked = []

    def fake(cve, **_):
        asked.append(cve)
        return {"vulnerabilities": []}

    counts = kev.sync_ranges(conn, cves=["cve-2020-0003", "CVE-2020-0001", "CVE-2099-9999"],
                             fetch=fake, sleeper=lambda _s: None)
    assert asked == ["CVE-2020-0003", "CVE-2020-0001"], "named CVEs only, in the order given"
    assert counts["looked_up"] == 2


# ── Version detection for KEV-listed products ───────────────────────────────

def test_jenkins_version_is_read_from_its_own_header():
    from eaglescope.scan import evidence
    from eaglescope.scan.evidence import load_rules

    rules = load_rules(load_config().config_dir)
    found = evidence.response_components([("x-jenkins", "2.426.3")], "", rules)
    assert [(c.name, c.version) for c in found] == [("Jenkins", "2.426.3")]


def test_deep_probes_read_grafana_jenkins_and_tomcat_versions():
    from eaglescope.scan import deep

    probes = deep.load_probes(load_config().config_dir)
    pages = {
        "/api/health": '{"commit": "abc", "database": "ok", "version": "10.2.3"}',
        "/login": "<footer>Jenkins ver. 2.426.3</footer>",
        "/": "<p>Apache Tomcat/9.0.83</p>",
    }

    def fetch(url):
        path = url.replace("http://h.example", "") or "/"
        return (200, pages[path]) if path in pages else None

    found = {(c.name, c.version) for c in deep.probe_components("http://h.example", probes, fetch)}
    assert found == {("Grafana", "10.2.3"), ("Jenkins", "2.426.3"), ("Apache Tomcat", "9.0.83")}


def test_a_detected_version_decides_a_kev_match_without_any_tech_field(conn):
    kev.sync(conn, feed(entry("CVE-2017-1000353", vendor="Jenkins", product="Jenkins")), source="file")
    conn.execute("INSERT INTO kev_ranges (cve_id, vendor, product, end_excl)"
                 " VALUES ('CVE-2017-1000353', 'jenkins', 'jenkins', '2.56')")
    record = base(host="ci.example.com", port=8080)
    kev.derive(record, kev.load_index(conn), components=[("Jenkins", "2.426.3")])
    assert record["kev_affected_count"] == 0, "2.426.3 is past the range, so it is not a finding"
    assert record["kev_out_of_range"] == 1

    older = base(host="ci.example.com", port=8080)
    kev.derive(older, kev.load_index(conn), components=[("Jenkins", "2.50")])
    assert older["kev_affected"] == ["CVE-2017-1000353"]


def test_component_rows_for_an_endpoint_reach_the_matcher(conn, tmp_path):
    from eaglescope.ingest import pipeline

    class Corr:
        components = [{"host": "ci.example.com", "port": 8080, "kind": "application",
                       "name": "Jenkins", "version": "2.50", "source": "response-header",
                       "evidence": "x-jenkins: 2.50"}]

    cfg = load_config()
    records = [base(host="ci.example.com", port=8080)]
    by_endpoint = pipeline._components_by_endpoint(records, Corr(), cfg)
    assert ("Jenkins", "2.50") in by_endpoint[("ci.example.com", 8080)]


# ── Confluence and Jira ─────────────────────────────────────────────────────

def test_confluence_reaches_every_kev_name_for_it(conn):
    kev.sync(conn, feed(
        entry("CVE-2023-22515", vendor="Atlassian", product="Confluence Data Center and Server"),
        entry("CVE-2021-26084", vendor="Atlassian", product="Confluence Server and Data Center"),
        entry("CVE-2022-26138", vendor="Atlassian", product="Confluence"),
        entry("CVE-2021-26086", vendor="Atlassian", product="Jira Server and Data Center"),
        entry("CVE-2099-5555", vendor="Atlassian", product="Bitbucket Server and Data Center"),
    ), source="file")
    index = kev.load_index(conn, load_config().config_dir)
    record = base(tech_names=["Confluence"])
    kev.derive(record, index)
    assert set(record["kev_cves"]) == {"CVE-2023-22515", "CVE-2021-26084", "CVE-2022-26138"}
    jira = base(tech_names=["Jira"])
    kev.derive(jira, index)
    assert jira["kev_cves"] == ["CVE-2021-26086"]
    assert "CVE-2099-5555" not in record["kev_cves"] + jira["kev_cves"], "no alias, no match"


def test_without_the_alias_file_confluence_matches_only_its_own_name(conn):
    kev.sync(conn, feed(entry("CVE-2023-22515", vendor="Atlassian", product="Confluence Data Center and Server")),
             source="file")
    record = base(tech_names=["Confluence"])
    kev.derive(record, kev.load_index(conn))
    assert record["kev_count"] == 0


def test_confluence_and_jira_versions_come_from_the_login_meta_tag():
    from eaglescope.scan import deep

    probes = deep.load_probes(load_config().config_dir)
    pages = {
        "/login.action": '<meta name="ajs-version-number" content="8.5.4">',
        "/login.jsp": '<meta name="ajs-version-number" content="9.12.4">',
    }

    def fetch(url):
        path = url.replace("http://h.example", "")
        return (200, pages[path]) if path in pages else None

    found = {(c.name, c.version) for c in deep.probe_components("http://h.example", probes, fetch)}
    assert ("Confluence", "8.5.4") in found and ("Jira", "9.12.4") in found


def test_a_confluence_version_past_the_fix_is_not_a_finding(conn):
    kev.sync(conn, feed(entry("CVE-2023-22515", vendor="Atlassian", product="Confluence Data Center and Server")),
             source="file")
    conn.execute("INSERT INTO kev_ranges (cve_id, vendor, product, start_incl, end_incl)"
                 " VALUES ('CVE-2023-22515', 'atlassian', 'confluence', '8.0.0', '8.5.1')")
    index = kev.load_index(conn, load_config().config_dir)
    patched = base(tech_names=["Confluence"], tech_versions={"Confluence": "8.5.4"})
    kev.derive(patched, index)
    assert patched["kev_affected_count"] == 0 and patched["kev_out_of_range"] == 1
    old = base(tech_names=["Confluence"], tech_versions={"Confluence": "8.5.0"})
    kev.derive(old, index)
    assert old["kev_affected"] == ["CVE-2023-22515"]


# ── Apache ──────────────────────────────────────────────────────────────────

def test_apache_server_header_reaches_all_httpd_kev_entries(conn):
    kev.sync(conn, feed(
        entry("CVE-2021-41773", vendor="Apache", product="HTTP Server"),
        entry("CVE-2021-42013", vendor="Apache", product="HTTP Server"),
        entry("CVE-2021-40438", vendor="Apache", product="Apache"),
        entry("CVE-2099-7777", vendor="Apache", product="ActiveMQ"),
    ), source="file")
    conn.execute("INSERT INTO kev_ranges (cve_id, vendor, product, start_incl, end_incl)"
                 " VALUES ('CVE-2021-41773', 'apache', 'http_server', '2.4.49', '2.4.49')")
    conn.execute("INSERT INTO kev_ranges (cve_id, vendor, product, start_incl, end_incl)"
                 " VALUES ('CVE-2021-42013', 'apache', 'http_server', '2.4.49', '2.4.50')")
    index = kev.load_index(conn, load_config().config_dir)

    # What the scan reads from "Server: Apache/2.4.49 (Unix)" after canonical naming.
    record = base(host="web.example.com", port=443)
    kev.derive(record, index, components=[("Apache HTTP Server", "2.4.49")])
    assert set(record["kev_affected"]) == {"CVE-2021-41773", "CVE-2021-42013"}
    assert "CVE-2021-40438" in record["kev_cves"], "the 'Apache' entry is reached by the alias"
    assert "CVE-2099-7777" not in record["kev_cves"], "ActiveMQ is not httpd"

    patched = base(host="web.example.com", port=443)
    kev.derive(patched, index, components=[("Apache HTTP Server", "2.4.58")])
    assert patched["kev_affected"] == [], "2.4.58 is past both ranges"
    assert patched["kev_out_of_range"] == 2
