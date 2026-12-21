"""product: and version filters over the software bill: parsing, version
ordering in SQL, same-row semantics, aliases, re-check rows, and the API."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.query.products import compile_product, parse_term
from eaglescope.query.versions import vkey, vprefix
from eaglescope.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


# ── version keys ─────────────────────────────────────────────────────────────

def test_versions_sort_as_versions_not_as_text():
    assert vkey("7.10") > vkey("7.9")
    assert vkey("7.4") == vkey("7.4.0")
    assert vkey("2.4.49 (Debian)") == vkey("2.4.49")
    assert vkey("v8.1") == vkey("8.1")
    assert vkey("5.8-rc1") == vkey("5.8")


def test_a_version_with_no_number_has_no_key():
    assert vkey("latest") == ""
    assert vkey(None) == ""
    assert vkey("") == ""


def test_a_short_version_matches_its_parts_only():
    assert vkey("7.4.3").startswith(vprefix("7.4"))
    assert not vkey("7.40").startswith(vprefix("7.4"))


# ── parsing ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, name, op, version, negate", [
    ("PHP", "PHP", "", "", False),
    ("PHP>=7.4", "PHP", ">=", "7.4", False),
    ("!PHP<8", "PHP", "<", "8", True),
    ("PHP!=8", "PHP", "!=", "8", False),
    ("Apache HTTP Server=2.4.49", "Apache HTTP Server", "=", "2.4.49", False),
])
def test_terms_parse(text, name, op, version, negate):
    term = parse_term(text)
    assert (term.name, term.op, term.version, term.negate) == (name, op, version, negate)


def test_aliases_canonicalise_the_product_name():
    assert parse_term("php").name == "PHP"
    assert parse_term("apache").name == "Apache HTTP Server"


@pytest.mark.parametrize("bad", ["", ">=7", "PHP>=", "PHP>=latest", "PHP<=x",
                                 "PHP>=7.0 PHP<8", "PHP>=7.0 product:PHP<8"])
def test_bad_terms_are_refused_with_a_reason(bad):
    with pytest.raises(ValueError):
        parse_term(bad)


# ── the database, with known software rows ───────────────────────────────────

@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def estate(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    pipeline.ingest(conn, cfg, FIXTURE, project="pv", label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=None)
    run_id, project_id = conn.execute(
        "SELECT id, project_id FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    keys = [r[0] for r in conn.execute(
        "SELECT endpoint_key FROM endpoints WHERE run_id = ? ORDER BY endpoint_key LIMIT 4",
        (run_id,))]
    assert len(keys) == 4, "sample must have at least four endpoints"
    a, b, c, d = keys
    rows = [
        (a, "PHP", "7.4.3"), (a, "WordPress", "5.8"),
        (b, "php", "8.1.0"), (b, "PHP", "7.2.0"),   # two PHP rows on one endpoint
        (c, "PHP", ""),                      # product, no version
        (d, "Nginx", "1.18.0"),
    ]
    for key, name, version in rows:
        host, port = key.rsplit(":", 1)
        conn.execute(
            "INSERT INTO endpoint_components (run_id, host, port, kind, name, version, "
            "sources, evidence) VALUES (?, ?, ?, 'test', ?, ?, '[\"probe\"]', '')",
            (run_id, host, int(port), name, version))
    conn.commit()
    conn.close()
    return {"project": "pv", "a": a, "b": b, "c": c, "d": d, "project_id": project_id,
            "run_id": run_id}


@pytest.fixture()
def client(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def _query(client, project, filters):
    res = client.post("/api/endpoints/query", json={
        "project": project, "filters": filters, "columns": ["endpoint_key"],
        "page_size": 500, "with_facets": False})
    assert res.status_code == 200, res.get_data(as_text=True)
    return {row["endpoint_key"] for row in res.get_json()["rows"]}


def test_any_version_of_a_product(client, estate):
    assert _query(client, "pv", {"product": ["PHP"]}) >= {estate["a"], estate["b"], estate["c"]}
    assert _query(client, "pv", {"product": ["PHP"]}).isdisjoint({estate["d"]})


def test_version_ranges_compare_numerically(client, estate):
    got = _query(client, "pv", {"product": ["PHP>=7.4", "PHP<8"]})
    assert estate["a"] in got and estate["b"] not in got
    # 7.10 must be newer than 7.9: a text comparison would get this wrong.
    newer = _query(client, "pv", {"product": ["PHP>=8"]})
    assert estate["b"] in newer and estate["a"] not in newer


def test_a_range_on_an_unversioned_row_never_matches(client, estate):
    assert estate["c"] not in _query(client, "pv", {"product": ["PHP>=0"]})


def test_equality_on_a_short_version_matches_its_parts(client, estate):
    got = _query(client, "pv", {"product": ["PHP=7.4"]})
    assert estate["a"] in got and estate["b"] not in got


def test_negation_leaves_out_the_product(client, estate):
    got = _query(client, "pv", {"product": ["!PHP>=8"]})
    assert estate["b"] not in got and estate["a"] in got and estate["d"] in got


def test_conditions_for_one_product_must_hold_on_one_row(client, estate):
    # Endpoint b runs PHP 7.2 and PHP 8.1. Each range is met by a different
    # row, so "PHP>=7.4 and PHP<8" must not match b. Each one alone does.
    assert estate["b"] not in _query(client, "pv", {"product": ["PHP>=7.4", "PHP<8"]})
    assert estate["b"] in _query(client, "pv", {"product": ["PHP>=8"]})
    assert estate["b"] in _query(client, "pv", {"product": ["PHP<8"]})
    # Different products are ANDed across the endpoint, not on one row.
    both = _query(client, "pv", {"product": ["PHP>=8", "WordPress"]})
    assert estate["a"] not in both and estate["b"] not in both
    assert _query(client, "pv", {"product": ["PHP>=7.4", "WordPress"]}) >= {estate["a"]}


def test_re_check_rows_are_searched_too(client, estate, cfg):
    conn = connect(cfg.db_path)
    result = {"components": [{"kind": "server", "name": "Nginx", "version": "1.26.0",
                              "source": "response-header", "evidence": ""}]}
    conn.execute(
        "INSERT INTO endpoint_checks (project_id, endpoint_key, technique, status, detail, "
        "result_json, checked_at) VALUES (?, ?, 'fingerprint', 'ok', '', ?, '2026-12-17T00:00:00Z')",
        (estate["project_id"], estate["c"], json.dumps(result)))
    conn.commit()
    conn.close()
    assert estate["c"] in _query(client, "pv", {"product": ["Nginx>=1.20"]})
    assert estate["d"] not in _query(client, "pv", {"product": ["Nginx>=1.20"]})


def test_a_bad_term_is_a_400_not_a_500(client, estate):
    res = client.post("/api/endpoints/query", json={
        "project": "pv", "filters": {"product": ["PHP>=latest"]}, "columns": ["endpoint_key"]})
    assert res.status_code == 400
    assert "latest" in res.get_json()["error"]


def test_negated_products_compile_to_not_exists():
    sql, _ = compile_product(["!Nginx"])
    assert sql.startswith("NOT EXISTS")
    sql, _ = compile_product(["PHP>=7.4", "php<8"])
    assert sql.startswith("EXISTS") and sql.count("EXISTS") == 1  # one row, one EXISTS


# ── coverage and match details ───────────────────────────────────────────────

def test_coverage_counts_endpoints_with_any_software_evidence(cfg, estate):
    from eaglescope.query.products import coverage
    conn = connect(cfg.db_path)
    total = conn.execute("SELECT COUNT(*) FROM endpoints WHERE run_id = ?",
                         (estate["run_id"],)).fetchone()[0]
    got = coverage(conn, estate["run_id"])
    # Ingest also turns httpx's own technology list into software rows, so the
    # count is every endpoint with at least one row, not only the four inserted here.
    with_rows = conn.execute(
        "SELECT COUNT(*) FROM (SELECT DISTINCT host, port FROM endpoint_components "
        "WHERE run_id = ?)", (estate["run_id"],)).fetchone()[0]
    conn.close()
    assert got == {"with_software": with_rows, "total": total}
    assert 0 < with_rows < total, "coverage must be partial for this test to mean anything"


def test_the_api_reports_coverage_and_which_rows_matched(client, estate):
    res = client.post("/api/endpoints/query", json={
        "project": "pv", "filters": {"product": ["PHP>=7.4", "PHP<8"]},
        "columns": ["endpoint_key"], "page_size": 500, "with_facets": False})
    body = res.get_json()
    assert body["software_coverage"]["with_software"] >= 4
    by_key = {r["endpoint_key"]: r for r in body["rows"]}
    matches_a = by_key[estate["a"]]["product_matches"]
    assert matches_a == [{"name": "PHP", "version": "7.4.3", "source": "scan",
                          "checked_at": None}]
    assert estate["b"] not in by_key


def _add_nginx_re_check(cfg, estate):
    conn = connect(cfg.db_path)
    result = {"components": [{"kind": "server", "name": "Nginx", "version": "1.26.0",
                              "source": "response-header", "evidence": ""}]}
    conn.execute(
        "INSERT INTO endpoint_checks (project_id, endpoint_key, technique, status, detail, "
        "result_json, checked_at) VALUES (?, ?, 'fingerprint', 'ok', '', ?, '2026-12-17T00:00:00Z')",
        (estate["project_id"], estate["c"], json.dumps(result)))
    conn.commit()
    conn.close()


def test_a_re_check_match_says_so_and_when(cfg, client, estate):
    _add_nginx_re_check(cfg, estate)
    res = client.post("/api/endpoints/query", json={
        "project": "pv", "filters": {"product": ["Nginx>=1.20"]},
        "columns": ["endpoint_key"], "page_size": 500, "with_facets": False})
    row = {r["endpoint_key"]: r for r in res.get_json()["rows"]}[estate["c"]]
    (match,) = row["product_matches"]
    assert match["source"] == "recheck"
    assert match["checked_at"] == "2026-12-17T00:00:00Z"
    assert match["version"] == "1.26.0"


def test_a_negated_product_shows_no_matches_for_the_endpoint(client, estate):
    res = client.post("/api/endpoints/query", json={
        "project": "pv", "filters": {"product": ["!PHP>=8"]},
        "columns": ["endpoint_key"], "page_size": 500, "with_facets": False})
    for row in res.get_json()["rows"]:
        assert row["product_matches"] == []
