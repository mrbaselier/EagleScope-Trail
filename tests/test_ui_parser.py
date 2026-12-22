"""The browser's query parser, suggestions and legend, run in a real browser.

The parser is JavaScript, so Python tests cannot see it. This loads the served
modules in headless Chromium and checks them. It is skipped, with the reason,
when Playwright or a Chromium binary is not available. To point at a specific
browser: EAGLESCOPE_CHROME=/path/to/chromium.
"""
from __future__ import annotations

import os
import shutil
import threading

import pytest

from eaglescope.config import load_config
from eaglescope.server import create_app

CATALOG = {
    "env": {"label": "Environment"},
    "title": {"label": "Title"},
    "no_waf": {"label": "No WAF", "type": "bool"},
    "risk_score": {"label": "Risk score"},
    "response_class": {"label": "Response class"},
}


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    from werkzeug.serving import make_server

    cfg = load_config()
    cfg.data_dir = tmp_path_factory.mktemp("ui")
    app = create_app(cfg)
    httpd = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


@pytest.fixture(scope="module")
def page(server):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("playwright is not installed (pip install playwright)")
    playwright = sync_playwright().start()
    executable = (os.environ.get("EAGLESCOPE_CHROME")
                  or shutil.which("chromium") or shutil.which("chromium-browser") or None)
    try:
        browser = playwright.chromium.launch(executable_path=executable,
                                             args=["--no-sandbox"])
    except Exception as exc:  # no browser installed on this machine
        playwright.stop()
        pytest.skip(f"no usable Chromium ({str(exc).splitlines()[0]})")
    page = browser.new_page()
    page.goto(server + "/")
    # The page's own modules are served from /static; load ours beside them.
    page.evaluate("""async () => {
        window.__m = {
          lib: await import('/static/app/lib.js'),
          legend: await import('/static/app/legend.js'),
          suggest: await import('/static/app/suggest.js'),
          scan: await import('/static/app/scan.js'),
        };
    }""")
    yield page
    browser.close()
    playwright.stop()


def parse(page, text):
    return page.evaluate(
        "([text, catalog]) => window.__m.lib.parseOmnibox(text, catalog)",
        [text, CATALOG])


# ── the parser ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, filters, search", [
    ("login", {}, "login"),
    ("env:prod", {"env": ["prod"]}, ""),
    ("-env:prod", {"env": ["!prod"]}, ""),
    ('title:"sign in"', {"title": ["sign in"]}, ""),
    ("env:prod env:staging", {"env": ["prod", "staging"]}, ""),
    ("risk_score>=45", {"risk_score": {"min": "45"}}, ""),
    ("no_waf", {"no_waf": ["true"]}, ""),
    ("-no_waf", {"no_waf": ["false"]}, ""),
    ("product:PHP>=7.4", {"product": ["PHP>=7.4"]}, ""),
    ("-product:WordPress", {"product": ["!WordPress"]}, ""),
])
def test_the_parser_reads_each_form(page, text, filters, search):
    got = parse(page, text)
    assert got["filters"] == filters
    assert got["search"] == search


def test_a_negated_colon_value_is_a_filter_not_free_text(page):
    # This read as free text before: the minus was taken for a word character.
    got = parse(page, "-env:prod")
    assert got["search"] == ""
    assert got["filters"] == {"env": ["!prod"]}


def test_quotes_keep_a_value_with_spaces_and_drop_the_quotes(page):
    # This lost its closing quote before.
    assert parse(page, 'title:"sign in"')["filters"] == {"title": ["sign in"]}


def test_free_text_and_filters_mix(page):
    got = parse(page, "login env:prod")
    assert got == {"filters": {"env": ["prod"]}, "search": "login"}


def test_every_example_in_the_legend_parses_as_documented(page):
    """The legend is the user's reference. Each example in it must do what it says."""
    examples = page.evaluate(
        "() => window.__m.legend.SYNTAX.map((s) => ({pattern: s.pattern, example: s.example}))")
    assert examples, "the legend lists no syntax"
    for entry in examples:
        got = parse(page, entry["example"])
        if entry["pattern"] == "word":
            assert got == {"filters": {}, "search": entry["example"]}, entry
        else:
            assert got["filters"] or got["search"] == "", (entry, got)
            assert got["search"] == "", f"{entry['example']!r} read as free text: {got}"


# ── suggestions ──────────────────────────────────────────────────────────────

def suggest(page, text, columns=None, facets=None, products=None):
    args = {
        "text": text,
        "columns": columns if columns is not None else [
            {"key": "env", "label": "Environment", "filter": "text"},
            {"key": "response_class", "label": "Response class", "filter": "list"},
            {"key": "no_waf", "label": "No WAF", "filter": "bool"},
            {"key": "risk_score", "label": "Risk score", "filter": "range"},
        ],
        "facets": facets or {"env": [
            {"value": "prod", "label": "prod", "count": 9},
            {"value": "staging", "label": "staging", "count": 2},
        ]},
        "products": products or [{"name": "PHP", "count": 5}, {"name": "Apache", "count": 2}],
    }
    return page.evaluate(
        "(a) => window.__m.suggest.suggestFor(a.text, {columns: a.columns, facets: a.facets, products: a.products})",
        args)


def test_a_partial_column_name_suggests_columns(page):
    got = suggest(page, "resp")
    assert got[0]["hint"] == "response_class"
    assert got[0]["insert"] == "response_class:"


def test_a_range_column_suggests_the_comparison_start(page):
    got = suggest(page, "risk")
    assert got[0]["insert"] == "risk_score>="


def test_a_column_colon_suggests_that_columns_values_from_the_result(page):
    got = suggest(page, "env:p")
    assert [s["insert"] for s in got] == ["env:prod"]
    assert got[0]["hint"] == "9"


def test_a_negated_value_keeps_the_minus_and_the_bang(page):
    got = suggest(page, "-env:!s")
    assert [s["insert"] for s in got] == ["-env:!staging"]


def test_product_names_are_suggested_with_counts(page):
    got = suggest(page, "product:P")
    assert [s["insert"] for s in got] == ["product:PHP"]
    assert got[0]["hint"] == "5 endpoints"


def test_a_product_name_with_a_space_is_quoted(page):
    got = suggest(page, "product:", products=[{"name": "Apache HTTP", "count": 1}])
    assert got[0]["insert"] == 'product:"Apache HTTP"'


def test_replacing_the_last_word_keeps_what_came_before(page):
    text = "env:prod resp"
    assert page.evaluate("([t, i]) => window.__m.suggest.replaceWord(t, i)",
                         [text, "response_class:"]) == "env:prod response_class:"


def test_nothing_is_suggested_for_an_empty_bar(page):
    assert suggest(page, "") == []


# ── scan presets ─────────────────────────────────────────────────────────────

def test_each_preset_is_a_distinct_set_of_the_three_checkboxes(page):
    presets = page.evaluate("() => window.__m.scan.SCAN_PRESETS.map((p) => ({id: p.id, values: p.values}))")
    assert [p["id"] for p in presets] == ["standard", "thorough", "deep", "all-in"]
    keys = {tuple(sorted(p["values"].items())) for p in presets}
    assert len(keys) == 4


def test_a_set_of_checkboxes_names_its_preset_or_none(page):
    def preset_for(values):
        return page.evaluate("(v) => { const p = window.__m.scan.presetFor(v); return p && p.id; }", values)
    assert preset_for({"shodanInternetdb": False, "deepFingerprint": False, "screenshots": False}) == "standard"
    assert preset_for({"shodanInternetdb": True, "deepFingerprint": False, "screenshots": False}) == "thorough"
    assert preset_for({"shodanInternetdb": True, "deepFingerprint": True, "screenshots": True}) == "deep"
    # Deep fingerprint alone is not a preset, so the form must say Custom.
    assert preset_for({"shodanInternetdb": False, "deepFingerprint": True, "screenshots": False}) is None
    everything = {"shodanInternetdb": True, "deepFingerprint": True, "screenshots": True,
                  "wayback": True, "saasDns": True, "permutations": True, "emailAuth": True}
    assert preset_for(everything) == "all-in"
    # Deep without the discovery sources is still Deep, not All-in.
    assert preset_for({"shodanInternetdb": True, "deepFingerprint": True, "screenshots": True}) == "deep"


def test_the_standard_preset_does_not_claim_to_be_passive(page):
    """Every preset makes at least one request per endpoint. Calling Standard
    passive would be wrong for any scan of a web server."""
    text = page.evaluate("() => window.__m.scan.SCAN_PRESETS[0].summary + ' ' + window.__m.scan.SCAN_PRESETS[0].targets")
    assert "passive" not in text.lower()
    assert "request" in text.lower()
