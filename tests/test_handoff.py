"""Hand-off and triage: plain host lists in and out, where each name came from,
and the title of a page after its JavaScript ran."""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope import cli
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.query.catalog import Catalog
from eaglescope.scan import evidence
from eaglescope.scan.runner import _parse_subfinder_line
from eaglescope.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"
PROJECT = "ho"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


def _seed(cfg, *, correlation=None):
    """Ingest the sample scan into a fresh project."""
    conn = connect(cfg.db_path)
    migrate(conn)
    conn.execute("INSERT OR IGNORE INTO projects (slug, name, created_at) VALUES (?, ?, ?)",
                 (PROJECT, PROJECT, "2026-12-18T00:00:00Z"))
    conn.commit()
    try:
        pipeline.ingest(conn, cfg, FIXTURE, project=PROJECT, label="seed",
                        allow_incomplete=True, allow_drift=True, correlation=correlation)
    finally:
        conn.close()


@pytest.fixture()
def client(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def _rows(client, columns: str, **extra):
    params = {"project": PROJECT, "columns": columns, "page_size": "500", **extra}
    res = client.get("/api/endpoints/query", query_string=params)
    assert res.status_code == 200, res.get_json()
    return res.get_json()["rows"]


# ── 1. plain host lists, in and out ───────────────────────────────────────

def test_the_host_export_is_one_plain_name_per_line(cfg, client):
    _seed(cfg)
    res = client.get("/api/endpoints/export", query_string={"project": PROJECT, "format": "txt"})
    assert res.status_code == 200
    assert res.mimetype == "text/plain"
    lines = res.get_data(as_text=True).splitlines()
    assert lines == sorted(set(lines)), "each host once, sorted"
    assert "gone.example.com" in lines
    assert all(" " not in line and ":" not in line for line in lines), "names only, no ports"


def test_the_host_export_follows_the_search(cfg, client):
    _seed(cfg)
    res = client.get("/api/endpoints/export",
                     query_string={"project": PROJECT, "format": "txt", "q": "gone"})
    assert res.get_data(as_text=True).splitlines() == ["gone.example.com"]


def test_scan_targets_can_come_from_standard_input(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("b.example.com, c.example.com # note\n\n10.0.0.1\n"))
    assert cli._targets_from_args(["a.example.com", "-"]) == [
        "a.example.com", "b.example.com", "c.example.com", "10.0.0.1"]


def test_standard_input_refuses_to_read_from_a_terminal(monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", Terminal())
    with pytest.raises(OSError):
        cli._targets_from_args(["-"])


def test_the_query_command_prints_hosts_one_per_line(cfg, capsys):
    _seed(cfg)
    code = cli.main(["--data", str(cfg.data_dir), "query", "--project", PROJECT,
                     "--format", "hosts"])
    assert code == 0
    lines = capsys.readouterr().out.splitlines()
    assert "gone.example.com" in lines
    assert lines == sorted(set(lines))


# ── 2. where each name came from ──────────────────────────────────────────

def test_subfinder_lines_give_the_name_and_its_sources():
    assert _parse_subfinder_line(
        '{"host":"API.example.com","sources":["crtsh","alienvault"]}'
    ) == ("api.example.com", {"crtsh", "alienvault"})
    assert _parse_subfinder_line('{"host":"x.example.com","source":"crtsh"}') == (
        "x.example.com", {"crtsh"})
    assert _parse_subfinder_line("plain.example.com") == ("plain.example.com", set())
    assert _parse_subfinder_line("{not json") == ("", set())
    assert _parse_subfinder_line("   ") == ("", set())


def test_found_by_reaches_the_grid(cfg, client):
    corr = {"found_by": {"gone.example.com": ["crtsh", "you entered"]}}
    _seed(cfg, correlation=corr)
    rows = _rows(client, "host,port,found_by")
    gone = [r for r in rows if r["host"] == "gone.example.com"]
    assert gone and all(r["found_by"] == ["crtsh", "you entered"] for r in gone)
    others = [r for r in rows if r["host"] == "shop.example.com"]
    assert others and all(r["found_by"] == [] for r in others)


def test_found_by_is_a_declared_column():
    catalog = Catalog(load_config())
    assert "found_by" in catalog
    assert catalog.get("found_by") is not None


# ── 3. the title after JavaScript ─────────────────────────────────────────

def test_a_page_title_is_read_from_html():
    assert evidence.page_title("<html><head><title>  Hello\n  there </title></head>") == "Hello there"
    assert evidence.page_title("<p>no title</p>") == ""
    assert evidence.page_title("") == ""


def test_a_rendered_title_fills_in_a_page_that_had_none(cfg, client):
    corr = {"rendered_titles": {"gone.example.com|443": "Rendered app"}}
    _seed(cfg, correlation=corr)
    rows = _rows(client, "host,port,title")
    gone = [r for r in rows if r["host"] == "gone.example.com" and r["port"] == 443]
    assert gone and gone[0]["title"] == "Rendered app"


def test_a_rendered_title_never_replaces_a_real_one(cfg, client):
    corr = {"rendered_titles": {"shop.example.com|443": "Should not win"}}
    _seed(cfg, correlation=corr)
    rows = _rows(client, "host,port,title")
    shop = [r for r in rows if r["host"] == "shop.example.com" and r["port"] == 443]
    assert shop and shop[0]["title"] == "Shop"


def test_the_evidence_pass_reads_the_rendered_page(tmp_path):
    """The headless body in httpx's CSV gives a rendered title and components, marked
    as coming from the rendered page. No request is made."""
    from eaglescope.scan import options as opts
    from eaglescope.scan.runner import ScanRun

    rendered = ('<html><head><title>Rendered by JS</title></head>'
                '<body><script src="/static/jquery-3.6.0.min.js"></script></body></html>')
    csv_path = tmp_path / "out.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["url", "stored_response_path",
                                                "screenshot_path", "headless_body"])
        writer.writeheader()
        writer.writerow({"url": "https://app.example.com:443", "stored_response_path": "",
                         "screenshot_path": "", "headless_body": rendered})
    run = ScanRun(opts.parse({"domains": ["example.com"], "subfinder": False,
                              "authorised": True}))
    run._collect_evidence(csv_path)
    assert run._rendered_titles == {"app.example.com|443": "Rendered by JS"}
    assert run._components, "the rendered page's markers were read"
    assert all(c["source"].startswith("rendered page") for c in run._components)
    # The row carried no stored response, so nothing else was read.
    assert json.dumps(run._screenshots) == "{}"


# ── 4. keyed passive sources, through subfinder's own provider file ───────

def test_subfinder_reads_a_provider_file_only_when_one_is_named():
    from eaglescope.scan import options as opts
    assert "-pc" not in opts.subfinder_argv("subfinder", "example.com")
    argv = opts.subfinder_argv("subfinder", "example.com", "/app/config/subfinder.yaml")
    assert argv[argv.index("-pc") + 1] == "/app/config/subfinder.yaml"


def test_the_provider_file_named_in_the_environment_is_used_when_it_exists(tmp_path, monkeypatch):
    from eaglescope.scan import options as opts
    from eaglescope.scan.runner import ScanRun
    run = ScanRun(opts.parse({"domains": ["example.com"], "subfinder": True,
                              "authorised": True}))
    monkeypatch.delenv("SUBFINDER_CONFIG", raising=False)
    assert run._provider_config() is None

    keys = tmp_path / "subfinder.yaml"
    keys.write_text("# keys live here, not in EagleScope\n", encoding="utf-8")
    monkeypatch.setenv("SUBFINDER_CONFIG", str(keys))
    assert run._provider_config() == str(keys)

    said: list[str] = []
    monkeypatch.setattr(run.progress, "note", said.append)
    monkeypatch.setenv("SUBFINDER_CONFIG", str(tmp_path / "missing.yaml"))
    assert run._provider_config() is None
    assert any("keyed sources are not used" in line for line in said)
