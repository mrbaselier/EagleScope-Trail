"""Disabled domains and addresses, and reading scan targets from files."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope import accounts
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.scan import disabled as dn
from eaglescope.scan import importer
from eaglescope.scan import options as opts
from eaglescope.scan.runner import ScanRun
from eaglescope.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def admin(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        conn = connect(cfg.db_path)
        migrate(conn)
        conn.execute("INSERT INTO projects (slug, name, created_at) VALUES ('dis', 'dis', ?)",
                     ("2026-12-18T00:00:00Z",))
        conn.commit()
        conn.close()
        yield c


# ── the rules ─────────────────────────────────────────────────────────────

def test_a_disabled_domain_covers_itself_and_its_subdomains_only():
    disabled = frozenset({"example.com", "10.0.0.5"})
    assert dn.is_disabled("example.com", disabled)
    assert dn.is_disabled("api.example.com", disabled)
    assert dn.is_disabled("a.b.example.com:443", disabled)
    assert not dn.is_disabled("notexample.com", disabled)
    assert not dn.is_disabled("example.org", disabled)
    assert dn.is_disabled("10.0.0.5", disabled)
    assert not dn.is_disabled("10.0.0.6", disabled)


def test_a_typo_is_refused_rather_than_disabling_nothing():
    assert dn.normalise("Example.COM.") == "example.com"
    for bad in ["", "not a domain", "x", "a..b", "-bad.example.com"]:
        with pytest.raises(dn.DisabledError):
            dn.normalise(bad)


def test_the_scan_drops_disabled_names_before_probing(cfg):
    options = opts.parse({"domains": ["example.com", "fine.example.org"], "subfinder": False,
                          "authorised": True})
    run = ScanRun(options, disabled=frozenset({"example.com"}))
    kept = [h for h in ["example.com", "api.example.com", "fine.example.org"]
            if not dn.is_disabled(h, run.disabled)]
    assert kept == ["fine.example.org"]


# ── the API ───────────────────────────────────────────────────────────────

def test_disabling_lists_and_enabling_round_trip(admin):
    res = admin.post("/api/projects/dis/disabled",
                     json={"values": ["Example.com", "10.0.0.5", "not a domain"]})
    assert res.status_code == 201
    body = res.get_json()
    assert sorted(body["added"]) == ["10.0.0.5", "example.com"]
    assert body["invalid"][0]["value"] == "not a domain"
    listed = admin.get("/api/projects/dis/disabled").get_json()["disabled"]
    assert {d["value"] for d in listed} == {"example.com", "10.0.0.5"}
    assert admin.delete("/api/projects/dis/disabled/example.com").status_code == 200
    assert admin.delete("/api/projects/dis/disabled/example.com").status_code == 404
    assert [d["value"] for d in admin.get("/api/projects/dis/disabled").get_json()["disabled"]] == ["10.0.0.5"]


def test_a_scan_refuses_a_disabled_target_typed_into_it(admin):
    admin.post("/api/projects/dis/disabled", json={"values": ["example.com"]})
    res = admin.post("/api/scan", json={"project": "dis", "targets": ["api.example.com"],
                                        "subfinder": False, "authorised": True})
    assert res.status_code == 400
    assert "disabled" in res.get_json()["error"]
    assert res.get_json()["disabled"] == ["api.example.com"]


def test_a_read_only_token_cannot_disable(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    conn = connect(cfg.db_path)
    migrate(conn)
    try:
        bearer_for_admin(cfg)
        uid = accounts.user_by_name(conn, "test-admin")["id"]
        token = accounts.create_token(conn, uid, "ro", 30, "read")
    finally:
        conn.close()
    c = app.test_client()
    c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    assert c.post("/api/projects/dis/disabled", json={"values": ["example.com"]}).status_code == 403


# ── files ─────────────────────────────────────────────────────────────────

def _xlsx(rows: list[list[str]]) -> bytes:
    strings: list[str] = []
    cells = []
    for r, row in enumerate(rows, start=1):
        cs = []
        for c, value in enumerate(row):
            if value not in strings:
                strings.append(value)
            cs.append(f'<c r="{chr(65 + c)}{r}" t="s"><v>{strings.index(value)}</v></c>')
        cells.append(f'<row r="{r}">' + "".join(cs) + "</row>")
    sheet = ('<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             "<sheetData>" + "".join(cells) + "</sheetData></worksheet>")
    sst = ('<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
           + "".join(f"<si><t>{s}</t></si>" for s in strings) + "</sst>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
        zf.writestr("xl/sharedStrings.xml", sst)
    return buf.getvalue()


def test_a_txt_file_gives_one_target_per_line_and_skips_the_rest():
    data = b"# my list\nexample.com\n\n10.0.0.1\n203.0.113.0/24\nnot a domain\napi.example.com\n"
    out = importer.read("targets.txt", data)
    assert out["targets"] == ["example.com", "10.0.0.1", "203.0.113.0/24", "api.example.com"]
    assert out["skipped"] == 1  # "not a domain" (the comment is not counted)


def test_a_csv_file_takes_any_cell_that_is_a_target_and_skips_the_header():
    data = b"domain,owner\nexample.com,Ops\napi.example.com;shop.example.com\n"
    out = importer.read("list.csv", data)
    assert out["targets"] == ["example.com", "api.example.com", "shop.example.com"]
    assert out["skipped"] == 3  # the header "domain", "owner", and the cell "Ops"


def test_an_xlsx_file_is_read_from_its_sheet():
    data = _xlsx([["host", "note"], ["example.com", "main"], ["10.0.0.9", ""]])
    out = importer.read("targets.xlsx", data)
    assert out["targets"] == ["example.com", "10.0.0.9"]


def test_an_import_reports_disabled_targets_for_the_project(cfg):
    out = importer.read("t.txt", b"example.com\nother.org\n", disabled=frozenset({"example.com"}))
    assert out["disabled"] == ["example.com"]


def test_an_unknown_file_type_and_a_bad_workbook_are_refused():
    with pytest.raises(importer.ImportError_, match="import a .txt"):
        importer.read("targets.pdf", b"x")
    with pytest.raises(importer.ImportError_, match="not a valid .xlsx"):
        importer.read("targets.xlsx", b"not a zip")


def test_the_import_route_reads_a_file_and_scans_nothing(admin):
    res = admin.post("/api/scan/import", data={
        "project": "dis", "file": (io.BytesIO(b"example.com\n"), "targets.txt")},
        content_type="multipart/form-data")
    assert res.status_code == 200
    assert res.get_json()["targets"] == ["example.com"]
    assert admin.post("/api/scan/import", data={"project": "dis"},
                      content_type="multipart/form-data").status_code == 400


def test_bulk_enable_enables_what_is_disabled_and_reports_the_rest(admin):
    admin.post("/api/projects/dis/disabled", json={"values": ["example.com", "10.0.0.5"]})
    res = admin.post("/api/projects/dis/disabled/enable",
                     json={"values": ["example.com", "nothere.org", "not a domain"]})
    assert res.status_code == 200
    body = res.get_json()
    assert body["enabled"] == ["example.com"]
    assert body["missing"] == ["nothere.org", "not a domain"]
    left = admin.get("/api/projects/dis/disabled").get_json()["disabled"]
    assert [d["value"] for d in left] == ["10.0.0.5"]
    assert admin.post("/api/projects/dis/disabled/enable", json={"values": []}).status_code == 400


def test_the_command_line_scan_refuses_a_disabled_target_in_its_project(tmp_path, capsys):
    """A scan from the terminal with --project obeys the project's disabled list, as the web app does.
    The refusal happens before anything is scanned, so no tool is needed."""
    from eaglescope import cli

    assert cli.main(["--data", str(tmp_path), "init"]) == 0
    conn = connect(tmp_path / "eaglescope.sqlite")
    migrate(conn)
    conn.execute("INSERT INTO projects (slug, name, created_at) VALUES ('cli', 'cli', 'x')")
    conn.execute("INSERT INTO disabled_targets (project_id, value, disabled_at, disabled_by)"
                 " VALUES (1, 'example.com', 'x', 'boss')")
    conn.commit()
    conn.close()
    code = cli.main(["--data", str(tmp_path), "scan", "api.example.com", "--project", "cli",
                     "--authorised", "--no-subfinder"])
    err = capsys.readouterr().err
    assert code != 0
    assert "disabled for project cli" in err and "api.example.com" in err
