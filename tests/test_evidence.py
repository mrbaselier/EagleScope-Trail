"""Passive evidence: reading stored responses, merging components, and the
opt-in deep probes (with a fake fetch, so no network)."""
from __future__ import annotations

from pathlib import Path

import pytest

from eaglescope.ingest import components as comp_mod
from eaglescope.scan import deep, evidence

CONFIG = Path(__file__).resolve().parent.parent / "config"

STORED = (
    "GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Mozilla\r\n\r\n"
    "HTTP/1.0 200 OK\r\n"
    "Server: Apache/2.4.49 (Debian)\r\n"
    "X-Powered-By: PHP/7.4.3\r\n"
    "Set-Cookie: PHPSESSID=abc; path=/\r\n"
    "Content-Type: text/html\r\n\r\n"
    '<html><head><link rel="icon" href="/favicon.ico">'
    '<meta name="generator" content="WordPress 5.8">'
    '<script src="/js/jquery-3.5.1.min.js"></script></head><body>hi</body></html>'
)


@pytest.fixture
def rules():
    return evidence.load_rules(CONFIG)


def test_the_last_response_in_a_stored_file_is_the_one_read():
    raw = ("GET / HTTP/1.1\r\n\r\nHTTP/1.1 301 Moved\r\nLocation: /x\r\n\r\n"
           "GET /x HTTP/1.1\r\n\r\nHTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n\r\nbody")
    headers, body = evidence.parse_stored_response(raw)
    assert ("server", "nginx/1.25.3") in headers
    assert body == "body"


def test_headers_cookies_meta_and_scripts_are_read(rules):
    headers, body = evidence.parse_stored_response(STORED)
    found = {(c.kind, c.name, c.version) for c in evidence.response_components(headers, body, rules)}
    assert ("server", "Apache", "2.4.49") in found
    assert ("os", "Debian", "") in found
    assert ("language", "PHP", "7.4.3") in found
    assert ("language", "PHP", "") in found                 # from the cookie
    assert ("cms", "WordPress", "5.8") in found
    assert ("library", "jquery", "3.5.1") in found


def test_aspnet_version_header_is_the_version_itself(rules):
    headers = [("x-aspnet-version", "4.0.30319")]
    found = evidence.response_components(headers, "", rules)
    assert [(c.name, c.version) for c in found] == [("ASP.NET", "4.0.30319")]


def test_the_same_product_from_two_sources_is_one_row(rules, tmp_path):
    headers, body = evidence.parse_stored_response(STORED)
    raw = [{"host": "example.test", "port": 443, "kind": c.kind, "name": c.name,
            "version": c.version, "source": c.source, "evidence": c.evidence}
           for c in evidence.response_components(headers, body, rules)]
    records = [{"host": "example.test", "port": 443,
                "tech": ["Apache HTTP Server:2.4.49", "PHP:7.4.3", "WordPress:5.8"]}]
    rows = comp_mod.build_rows(records, raw, CONFIG)
    names = [(r.name, r.version) for r in rows]
    assert names.count(("Apache HTTP Server", "2.4.49")) == 1   # header + httpx
    assert names.count(("PHP", "7.4.3")) == 1
    assert names.count(("PHP", "")) == 0                         # absorbed by 7.4.3
    assert names.count(("WordPress", "5.8")) == 1
    apache = next(r for r in rows if r.name == "Apache HTTP Server")
    assert {"response-header", "httpx-tech"} <= apache.sources


def test_an_unversioned_mention_stays_when_versions_disagree(rules):
    records = []
    raw = [
        {"host": "h", "port": 80, "kind": "language", "name": "PHP", "version": "7.4.3",
         "source": "response-header", "evidence": ""},
        {"host": "h", "port": 80, "kind": "language", "name": "PHP", "version": "8.1.0",
         "source": "response-header", "evidence": ""},
        {"host": "h", "port": 80, "kind": "language", "name": "PHP", "version": "",
         "source": "cookie", "evidence": ""},
    ]
    rows = comp_mod.build_rows(records, raw, CONFIG)
    assert sorted(r.version for r in rows) == ["", "7.4.3", "8.1.0"]


def test_deep_probes_read_versions_and_manifests():
    probes = deep.load_probes(CONFIG)
    pages = {
        "https://ex.test/readme.html": (200, "<h1>WordPress</h1> Version 6.2.1"),
        "https://ex.test/CHANGELOG.txt": (200, "unrelated text"),
        "https://ex.test/package.json": (200, '{"dependencies":{"lodash":"^4.17.21"},'
                                            '"devDependencies":{"jest":"29.0.0"}}'),
        "https://ex.test/composer.json": (404, ""),
    }
    comps = deep.probe_components("https://ex.test", probes,
                                  lambda url: pages.get(url, (404, "")))
    got = {(c.kind, c.name, c.version, c.source) for c in comps}
    assert ("cms", "WordPress", "6.2.1", "probe:/readme.html") in got
    assert ("library", "lodash", "^4.17.21", "probe:/package.json") in got
    assert ("library", "jest", "29.0.0", "probe:/package.json") in got
    assert not any(c.name == "Drupal" for c in comps)


def test_deep_probe_skips_a_page_without_its_marker():
    probes = deep.load_probes(CONFIG)
    comps = deep.probe_components(
        "https://ex.test", probes,
        lambda url: (200, "Version 1.2.3") if url.endswith("/readme.html") else (404, ""))
    assert comps == []          # "Version 1.2.3" alone does not name WordPress


def test_deep_probe_never_follows_a_redirect_or_reads_past_the_limit():
    assert deep.READ_LIMIT == 256 * 1024
    opener_handlers = [type(h).__name__ for h in deep._OPENER.handlers]
    assert "_NoRedirect" in opener_handlers
