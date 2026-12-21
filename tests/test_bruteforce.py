"""Manual DNS brute force: the wordlist rules, the scope and rate limits, the scan
step, and who may store a wordlist."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from eaglescope import accounts
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.scan import bruteforce as bf
from eaglescope.scan import options as opts
from eaglescope.scan import plan, tools
from eaglescope.scan.runner import BRUTE_FORCE, ScanRun
from eaglescope.server import create_app


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


# ── the wordlist ───────────────────────────────────────────────────────────

def test_a_wordlist_is_cleaned_and_counted():
    text = "WWW\n# a comment\n  api  # trailing\n\nwww\nbad name!\n-dash\nmail.\n"
    words, skipped = bf.clean_words(text)
    assert words == ["www", "api", "mail"]
    assert skipped == 2, "'bad name!' and '-dash' are not DNS labels"


def test_a_wordlist_with_no_usable_names_is_refused():
    with pytest.raises(bf.WordlistError):
        bf.clean_words("# only comments\n\n!!!\n")


def test_an_over_long_wordlist_is_refused_not_truncated(monkeypatch):
    monkeypatch.setattr(bf, "MAX_WORDS", 3)
    with pytest.raises(bf.WordlistError, match="limit is 3"):
        bf.clean_words("a\nb\nc\nd\n")


def test_a_stored_wordlist_round_trips(cfg):
    summary = bf.store_wordlist(cfg.data_dir, "words.txt", b"www\napi\n!!\n")
    assert summary == {"name": "words.txt", "words": 2, "skipped": 1}
    assert bf.list_wordlists(cfg.data_dir) == [{"name": "words.txt", "words": 2}]
    assert Path(bf.resolve_wordlist(cfg.data_dir, "words.txt")).is_file()
    assert bf.delete_wordlist(cfg.data_dir, "words.txt")
    assert bf.list_wordlists(cfg.data_dir) == []


@pytest.mark.parametrize("name", ["../escape.txt", "a/b.txt", "no-extension", ".hidden.txt", ""])
def test_a_wordlist_name_is_only_ever_a_plain_file_name(cfg, name):
    with pytest.raises(bf.WordlistError):
        bf.store_wordlist(cfg.data_dir, name, b"www\n")
    with pytest.raises(bf.WordlistError):
        bf.resolve_wordlist(cfg.data_dir, name)


def test_a_binary_upload_is_refused(cfg):
    with pytest.raises(bf.WordlistError, match="UTF-8"):
        bf.store_wordlist(cfg.data_dir, "bin.txt", b"\xff\xfe\x00\x01")


def test_an_oversized_upload_is_refused(cfg, monkeypatch):
    monkeypatch.setattr(bf, "MAX_UPLOAD_BYTES", 10)
    with pytest.raises(bf.WordlistError):
        bf.store_wordlist(cfg.data_dir, "big.txt", b"x" * 11)


def test_the_rate_is_bounded():
    assert bf.rate_ok(50) == 50
    for bad in (0, 501):
        with pytest.raises(bf.WordlistError):
            bf.rate_ok(bad)


# ── the scan options ───────────────────────────────────────────────────────

def _payload(**extra):
    return {"domains": ["example.com"], "subfinder": False, "authorised": True, **extra}


def test_brute_force_is_off_unless_asked():
    options = opts.parse(_payload())
    assert options.brute_force is False and options.brute_wordlist == ""


def test_brute_force_needs_a_wordlist_path_from_the_server():
    with pytest.raises(opts.OptionError, match="needs a wordlist"):
        opts.parse(_payload(brute_force=True))


def test_a_browser_cannot_smuggle_a_path_into_brute_force():
    """The payload's own `brute_wordlist` is ignored. Only the server's resolved path counts."""
    with pytest.raises(opts.OptionError, match="needs a wordlist"):
        opts.parse(_payload(brute_force=True, brute_wordlist="/etc/passwd"))


def test_brute_force_needs_a_domain():
    with pytest.raises(opts.OptionError, match="needs at least one domain"):
        opts.parse({"targets": "10.0.0.5", "subfinder": False, "authorised": True,
                    "brute_force": True}, wordlist_path="/tmp/x.txt")


def test_brute_force_rate_is_bounded_in_the_options():
    with pytest.raises(opts.OptionError):
        opts.parse(_payload(brute_force=True, brute_rate=9000), wordlist_path="/tmp/x.txt")
    good = opts.parse(_payload(brute_force=True, brute_rate=20), wordlist_path="/tmp/x.txt")
    assert good.brute_force and good.brute_rate == 20


def test_the_plan_states_the_extra_dns_traffic():
    steps = plan.build(_payload(brute_force=True, brute_rate=20),
                       wordlist_path="/tmp/x.txt")["steps"]
    brute = [s for s in steps if s["name"] == "Brute force names (manual)"]
    assert brute and "20 queries a second" in brute[0]["detail"]


def test_the_dnsx_command_is_rate_limited_and_scoped_to_one_domain():
    argv = opts.dnsx_bruteforce_argv("dnsx", domain="example.com",
                                     wordlist="/w.txt", rate=25)
    assert argv[argv.index("-d") + 1] == "example.com"
    assert argv[argv.index("-w") + 1] == "/w.txt"
    assert argv[argv.index("-rl") + 1] == "25"


# ── the scan step ──────────────────────────────────────────────────────────

def _fake_dnsx(directory: Path, probe_json: str, brute_json: str) -> str:
    """Stands in for dnsx: `-l` is the wildcard probe, `-w` the guesses."""
    (directory / "probe.jsonl").write_text(probe_json, encoding="utf-8")
    (directory / "brute.jsonl").write_text(brute_json, encoding="utf-8")
    script = directory / "dnsx"
    script.write_text(
        "#!/bin/sh\n"
        rf'case "$*" in -l\ *|*\ -l\ *) cat "{directory}/probe.jsonl" ;; '
        f'*) cat "{directory}/brute.jsonl" ;; esac\n', encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


def _rec(host, *ips):
    return json.dumps({"host": host, "a": list(ips)}) + "\n"


def test_the_brute_force_step_keeps_only_names_under_the_domain(tmp_path, monkeypatch):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\napi\n", encoding="utf-8")
    fake = _fake_dnsx(tmp_path, probe_json="",
                      brute_json=_rec("api.example.com", "10.1.1.1")
                      + _rec("www.example.com.", "10.1.1.2")
                      + _rec("evil.example.org", "10.1.1.3"))
    monkeypatch.setattr(tools, "find", lambda name: fake if name == "dnsx" else None)

    options = opts.parse(_payload(brute_force=True, brute_rate=50),
                         wordlist_path=str(wordlist))
    run = ScanRun(options)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    found = run._brute_force(scan_dir)
    assert found == {"api.example.com", "www.example.com"}
    assert run._found_by["api.example.com"] == {BRUTE_FORCE}


def test_a_wildcard_zone_loses_only_the_guesses_that_resolve_to_its_wildcard(tmp_path, monkeypatch):
    """dnsx does not filter wildcards in brute mode, so the runner does: a random label
    under the domain answers 10.9.9.9, so guesses that resolve only to 10.9.9.9 are noise."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\napi\nreal\n", encoding="utf-8")
    fake = _fake_dnsx(tmp_path,
                      probe_json=_rec("x1.example.com", "10.9.9.9")
                      + _rec("x2.example.com", "10.9.9.9"),
                      brute_json=_rec("api.example.com", "10.9.9.9")
                      + _rec("www.example.com", "10.9.9.9", "10.1.1.2")   # one real address
                      + _rec("real.example.com", "10.9.9.9"))
    monkeypatch.setattr(tools, "find", lambda name: fake if name == "dnsx" else None)
    run = ScanRun(opts.parse(_payload(brute_force=True, brute_rate=50),
                             wordlist_path=str(wordlist)))
    said: list[str] = []
    monkeypatch.setattr(run.progress, "note", said.append)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    assert run._brute_force(scan_dir) == {"www.example.com"}
    assert any("answers random names" in line and "10.9.9.9" in line for line in said)
    assert any("dropped 2 wildcard answers" in line for line in said)


def test_a_zone_without_a_wildcard_keeps_every_guess(tmp_path, monkeypatch):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("api\n", encoding="utf-8")
    fake = _fake_dnsx(tmp_path, probe_json="",
                      brute_json=_rec("api.example.com", "10.9.9.9"))
    monkeypatch.setattr(tools, "find", lambda name: fake if name == "dnsx" else None)
    run = ScanRun(opts.parse(_payload(brute_force=True, brute_rate=50),
                             wordlist_path=str(wordlist)))
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    assert run._brute_force(scan_dir) == {"api.example.com"}


def test_without_dnsx_the_step_says_so_and_guesses_nothing(tmp_path, monkeypatch):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("www\n", encoding="utf-8")
    monkeypatch.setattr(tools, "find", lambda name: None)
    run = ScanRun(opts.parse(_payload(brute_force=True), wordlist_path=str(wordlist)))
    said: list[str] = []
    monkeypatch.setattr(run.progress, "note", said.append)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    assert run._brute_force(scan_dir) == set()
    assert any("dnsx" in line for line in said)


# ── who may store a wordlist ───────────────────────────────────────────────

@pytest.fixture()
def tokens(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    admin = accounts.create_user(conn, username="wl-admin", password="Correct-horse-1",
                                 role="admin", must_change=False)
    viewer = accounts.create_user(conn, username="wl-viewer", password="Correct-horse-2",
                                  role="viewer", must_change=False)
    out = {"admin": accounts.create_token(conn, admin, "admin-test"),
           "viewer": accounts.create_token(conn, viewer, "viewer-test")}
    conn.close()
    return out


@pytest.fixture()
def client(cfg, monkeypatch, tokens):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    app = create_app(cfg)
    app.config.update(TESTING=True)
    with app.test_client() as c:
        yield c


def _as(client, token):
    client.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    return client


def test_a_viewer_cannot_store_a_wordlist(client, tokens):
    res = _as(client, tokens["viewer"]).post("/api/wordlists?name=words.txt", data="www\n",
                                             content_type="text/plain")
    assert res.status_code == 403


def test_an_admin_can_store_list_and_remove_a_wordlist(client, tokens, cfg):
    c = _as(client, tokens["admin"])
    res = c.post("/api/wordlists?name=words.txt", data="www\napi\n", content_type="text/plain")
    assert res.status_code == 201 and res.get_json()["words"] == 2
    listed = c.get("/api/wordlists").get_json()["wordlists"]
    assert [w["name"] for w in listed] == ["words.txt"]
    assert c.delete("/api/wordlists/words.txt").status_code == 200
    assert c.delete("/api/wordlists/words.txt").status_code == 404


def test_a_scan_refuses_an_unknown_stored_wordlist(client, tokens):
    c = _as(client, tokens["admin"])
    c.post("/api/projects", json={"slug": "bf", "name": "bf"})
    res = c.post("/api/scan", json={"project": "bf", "targets": "example.com",
                                    "subfinder": False, "authorised": True,
                                    "brute_force": True, "brute_wordlist": "missing.txt"})
    assert res.status_code == 400
    assert "no stored wordlist" in res.get_json()["error"]


def test_a_scan_refuses_a_wordlist_path_typed_into_the_browser(client, tokens):
    c = _as(client, tokens["admin"])
    c.post("/api/projects", json={"slug": "bf2", "name": "bf2"})
    res = c.post("/api/scan", json={"project": "bf2", "targets": "example.com",
                                    "subfinder": False, "authorised": True,
                                    "brute_force": True, "brute_wordlist": "/etc/passwd"})
    assert res.status_code == 400
    assert "wordlist name" in res.get_json()["error"]
