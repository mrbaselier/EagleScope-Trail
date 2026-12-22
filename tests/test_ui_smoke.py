"""Browser smoke test: every page and every drawer tab draws, with no error.

The unit tests cannot see a JavaScript error on a page, and that is how a broken drawer
once froze the app. This loads the real app in headless Chromium, on a sample scan, signs
in with an API token, and opens every page, every Overview sub-view and every drawer tab.
It fails on any uncaught page error, any error panel, any loading state that never ends,
and any drawer tab that cannot be shown. It also checks that the section links work when
typed, and that Escape closes the drawer.

It is skipped, with the reason, where Playwright or a Chromium binary is missing. The CI
browser job runs it with a skip check, so a skip there is a failure. To point at a browser:
EAGLESCOPE_CHROME=/path/to/chromium.
"""
from __future__ import annotations

import os
import shutil
import threading
from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin  # noqa: F401  (creates the admin account)

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"
SLUG = "smoke"

# Every page the sidebar and the section tabs open.
PAGES = ["#exec", "#technology", "#findings", "#gallery", "#changes", "#discovered", "#runs", "#coverage",
         "#methodology", "#schedule-summary", "#verify-run", "#verify-history",
         "#verify-agreements", "#verify-templates", "#settings"]
# Section ids typed as an address open their first tab.
SECTION_LINKS = {"#fix": "#findings", "#data": "#runs", "#changed": "#changes",
                 "#summary": "#exec", "#schedules": "#schedule-summary", "#verify": "#verify-run"}
OVERVIEW_VIEWS = ["Network", "Application", "Certificates", "On-prem", "Cloud",
                  "Devices", "Discovery Graph", "All assets"]
DRAWER_TABS = ["Overview", "Why this score", "DNS & edge", "Technology", "History", "Related",
               "Raw record"]


@pytest.fixture(scope="module")
def cfg(tmp_path_factory):
    conf = load_config()
    conf.data_dir = tmp_path_factory.mktemp("smoke")
    return conf


@pytest.fixture(scope="module")
def token(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    conn.execute("INSERT INTO projects (slug, name, created_at) VALUES (?, 'Smoke', '2026-12-18T00:00:00Z')",
                 (SLUG,))
    conn.commit()
    conn.close()
    pipeline.ingest(connect(cfg.db_path), cfg, FIXTURE, project=SLUG, label="smoke",
                    allow_incomplete=True, allow_drift=True, correlation=None)
    # A signed-in browser session, as a person would have after the authenticator code.
    # (A bearer token is for the API: the page itself would still show the sign-in screen.)
    from eaglescope import accounts

    bearer_for_admin(cfg)  # makes sure the admin account exists
    conn = connect(cfg.db_path)
    try:
        uid = accounts.user_by_name(conn, "test-admin")["id"]
        cookie, _csrf = accounts.create_session(conn, uid)
    finally:
        conn.close()
    return cookie


@pytest.fixture(scope="module")
def server(cfg, token):
    from werkzeug.serving import make_server

    app = create_app(cfg)
    httpd = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


@pytest.fixture(scope="module")
def browser_page(server, token):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("playwright is not installed (pip install playwright)")
    playwright = sync_playwright().start()
    executable = (os.environ.get("EAGLESCOPE_CHROME")
                  or shutil.which("chromium") or shutil.which("chromium-browser") or None)
    try:
        browser = playwright.chromium.launch(executable_path=executable, args=["--no-sandbox"])
    except Exception as exc:  # no browser installed on this machine
        playwright.stop()
        pytest.skip(f"no usable Chromium ({str(exc).splitlines()[0]})")
    page = browser.new_page(viewport={"width": 1300, "height": 1000})
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.context.add_cookies([{"name": "eagle_session", "value": token, "url": server}])
    # The check that matters: the page is signed in, not showing the sign-in screen.
    page.goto(server + "/#exec")
    page.wait_for_selector("text=Sign in", state="detached", timeout=20000)
    page.errors = errors
    yield page
    browser.close()
    playwright.stop()


def _stable(page, timeout_ms=20000):
    """Wait until no loading state is left and the page text has stopped changing.

    A loading state that never clears is a stuck page, and this fails on it."""
    deadline = timeout_ms
    last = None
    while deadline > 0:
        busy = page.locator(".loading").count()
        text = page.locator("body").inner_text()
        if busy == 0 and text == last and len(text) > 0:
            return
        last = text
        page.wait_for_timeout(400)
        deadline -= 400
    raise AssertionError(f"the page did not settle: a loading state is still showing "
                         f"({page.locator('.loading').count()} found)")


def _settle(page, server_url, hash_):
    page.goto(server_url + "/" + hash_)
    _stable(page)


def _no_error_panel(page, where):
    panels = page.locator(".banner.error", has_text="could not be shown")
    assert panels.count() == 0, f"{where}: an error panel is showing: {panels.first.inner_text()}"


def test_every_page_draws_without_an_error(browser_page, server):
    page = browser_page
    page.errors.clear()
    for hash_ in PAGES:
        _settle(page, server, hash_)
        _no_error_panel(page, hash_)
    assert page.errors == [], f"page errors: {page.errors}"


def test_every_overview_view_draws(browser_page, server):
    page = browser_page
    page.errors.clear()
    _settle(page, server, "#exec")
    for label in OVERVIEW_VIEWS:
        page.get_by_text(label, exact=True).first.click()
        page.wait_for_timeout(600)
        _no_error_panel(page, f"overview {label}")
    assert page.errors == [], f"page errors: {page.errors}"


def test_every_drawer_tab_draws_and_escape_closes_it(browser_page, server):
    page = browser_page
    page.errors.clear()
    _settle(page, server, "#exec")
    page.locator("table.grid tbody tr td").nth(1).click()
    page.wait_for_selector(".drawer", timeout=20000)
    for label in DRAWER_TABS:
        page.locator(".drawer .drawer-tabs button", has_text=label).first.click()
        page.wait_for_timeout(500)
        _no_error_panel(page, f"drawer tab {label}")
        assert page.locator(".drawer-body").count() == 1
    page.keyboard.press("Escape")
    page.wait_for_selector(".drawer", state="detached", timeout=5000)
    assert page.errors == [], f"page errors: {page.errors}"


def test_the_brute_force_switch_opens_its_wordlist_controls(browser_page, server):
    """Manual brute force is off until ticked, and ticking it shows the wordlist
    choice and the rate, with no page error."""
    page = browser_page
    page.errors.clear()
    _settle(page, server, "#runs")
    # The scan form draws before the scanner check returns. If the switch is ticked in that window,
    # the notice replaces the form afterwards and the wordlist never appears. So wait for the
    # check to finish (the network goes quiet) before looking at either.
    page.wait_for_load_state("networkidle")
    switch = page.get_by_label("Brute-force names under my domains", exact=False)
    switch.or_(page.get_by_text("The scanners are not installed here.")).first.wait_for(timeout=15000)
    page.wait_for_timeout(300)
    if switch.count() == 0:
        # The scan form is shown only where the scanners are installed. Elsewhere the
        # page says so in its place, and that notice is what must show.
        page.get_by_text("The scanners are not installed here.").wait_for(timeout=15000)
        assert page.errors == [], f"page errors: {page.errors}"
        return
    assert switch.count() == 1, "the brute-force switch is on the scan form"
    assert not switch.is_checked(), "brute force is off by default"
    assert page.get_by_text("choose a stored wordlist").count() == 0
    switch.check()
    page.get_by_text("choose a stored wordlist").wait_for(timeout=15000)
    assert page.get_by_text("Queries per second").count() >= 1
    assert page.errors == [], f"page errors: {page.errors}"


def test_the_gallery_says_so_when_a_scan_has_no_screenshots(browser_page, server):
    page = browser_page
    page.errors.clear()
    _settle(page, server, "#gallery")
    page.get_by_text("No screenshots in this scan").wait_for(timeout=15000)
    assert page.errors == [], f"page errors: {page.errors}"


@pytest.mark.parametrize("typed,lands_on", sorted(SECTION_LINKS.items()))
def test_a_typed_section_link_opens_its_first_tab(browser_page, server, typed, lands_on):
    page = browser_page
    page.goto(server + "/" + typed)
    _stable(page)
    # The app rewrites the address once it has drawn the first tab.
    page.wait_for_function("want => location.hash === want", arg=lands_on, timeout=15000)
    assert page.url.endswith(lands_on), f"{typed} landed on {page.url}"


def test_the_dashboard_charts_draw_on_the_executive_page(browser_page, server):
    """The new charts load and draw. With one run only, the flow chart says it needs a
    previous run and the radar has no comparison shape; both are checked, not skipped."""
    page = browser_page
    page.errors.clear()
    _settle(page, server, "#exec")
    page.wait_for_selector(".dashboard-charts", timeout=20000)
    for title in ("Posture at a glance", "Where the findings went",
                  "How long open findings have been open", "Scan health",
                  "Hosts by environment", "Exposure against risk", "Ports exposed"):
        assert page.locator("section.card h3", has_text=title).count() == 1, title
    # Radar, treemap and bubble are SVG; the flow chart is replaced by its message here.
    assert page.locator(".dashboard-charts svg[role='img']").count() >= 3
    assert page.locator(".dashboard-charts", has_text="needs a previous run").count() >= 1
    _no_error_panel(page, "dashboard")
    assert page.errors == [], f"page errors: {page.errors}"


def test_the_devices_tab_lists_hosts_and_the_graph_can_show_only_devices(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    page.get_by_role("button", name="Devices", exact=True).click()
    _stable(page)
    assert page.locator("text=hosts").count() > 0
    shots = os.environ.get("EAGLESCOPE_SHOTS")
    if shots:
        os.makedirs(shots, exist_ok=True)
        page.screenshot(path=os.path.join(shots, "devices.png"), full_page=False)
    page.get_by_role("button", name="Discovery Graph", exact=True).click()
    _stable(page)
    box = page.get_by_label("Devices only")
    box.check()
    _stable(page)
    assert box.is_checked()


def test_the_dashboard_charts_draw_and_can_be_saved_as_pictures(browser_page, server):  # noqa: F811
    """The exposure bubble chart and the environment treemap draw without errors. With EAGLESCOPE_SHOTS set,
    their pictures are saved for a visual check."""
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    shots = os.environ.get("EAGLESCOPE_SHOTS")
    for title in ("Exposure against risk", "Hosts by environment"):
        panel = page.locator(".card", has_text=title).first
        panel.wait_for()
        svg = panel.locator("svg").first
        assert svg.count() == 1
        if shots:
            os.makedirs(shots, exist_ok=True)
            svg.screenshot(path=os.path.join(shots, title.split()[0].lower() + ".png"))


def test_the_menu_has_the_easm_section_and_the_docs_page(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    for label in ("EASM", "Asset Overview", "Software", "EASM Reports", "Docs",
                  "Security Scan Reports"):
        assert page.locator(f"text={label}").first.is_visible(), label
    page.locator("button.m-item", has_text="Docs").first.click()
    page.wait_for_selector("text=Upgrade manual", timeout=10000)
    page.locator("button.btn", has_text="Upgrade manual").first.click()
    page.wait_for_selector(".doc-body h1, .doc-body h2", timeout=10000)
    assert page.locator(".doc-body h1").first.inner_text().strip() == "Upgrade manual"
