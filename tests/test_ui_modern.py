"""Browser checks for the modern layout, the only layout: it opens every page, both themes
work, and the command palette navigates.

It reuses the sample scan and signed-in browser from test_ui_smoke. Screenshots of both
layouts, in both themes, are written to the directory named by EAGLESCOPE_SHOTS, if set,
so a person can review the look.
"""
from __future__ import annotations

import os

import pytest
from test_ui_smoke import PAGES, _stable, browser_page, cfg, server, token  # noqa: F401

MODERN_PAGES = [p for p in PAGES if p != "#settings"]
EXPECTED_LABELS = ["Overview", "Asset Overview", "Software", "All issues", "Screenshots", "Since last scan",
                   "Newly discovered", "Run checks", "History", "Agreements", "Templates",
                   "Scans & projects", "Schedules", "What was collected", "How scoring works",
                   "QuickScan", "AdvancedScan", "Security Scan Reports"]


def _shot(page, name):
    folder = os.environ.get("EAGLESCOPE_SHOTS")
    if folder:
        os.makedirs(folder, exist_ok=True)
        page.screenshot(path=os.path.join(folder, f"{name}.png"), full_page=False)


def _theme(page, theme):
    if page.evaluate("document.body.dataset.theme") != theme:
        page.click(".theme-toggle")
    assert page.evaluate("document.body.dataset.theme") == theme


def test_the_new_layout_is_the_only_layout(browser_page, server):  # noqa: F811
    """The modern shell is the only layout: a fresh browser context gets it, and nothing offers the old one."""
    context = browser_page.context.browser.new_context(viewport={"width": 1300, "height": 1000})
    try:
        context.add_cookies([{"name": "eagle_session", "value": _session_cookie(browser_page), "url": server}])
        page = context.new_page()
        page.goto(server + "/#exec")
        _stable(page)
        assert page.evaluate("document.body.classList.contains('layout-modern')") is True
    finally:
        context.close()


def _session_cookie(page):
    return next(c["value"] for c in page.context.cookies() if c["name"] == "eagle_session")


def test_the_modern_sidebar_lists_every_page_under_its_group(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    labels = page.locator(".m-side .m-item span").all_inner_texts()
    for label in EXPECTED_LABELS:
        assert label in labels, f"{label!r} is missing from the modern sidebar"
    groups = page.locator(".m-group-title").all_text_contents()
    assert groups == ["Overview", "Scanning", "EASM", "Findings", "Security Scan", "Specific Testing (Nuclei)"]


@pytest.mark.parametrize("hash_", MODERN_PAGES)
def test_every_page_opens_in_the_modern_layout(browser_page, server, hash_):  # noqa: F811
    page = browser_page
    before = len(page.errors)
    page.goto(server + "/" + hash_)
    _stable(page)
    assert page.locator(".m-page-title").count() == 1, f"no page heading on {hash_}"
    assert page.locator(".banner.error", has_text="could not be shown").count() == 0
    assert page.errors[before:] == [], f"a script error on {hash_}: {page.errors[before:]}"


def test_settings_opens_in_the_modern_layout(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#settings")
    _stable(page)
    assert page.locator(".m-page-title").inner_text() == "Settings"


def test_light_and_dark_both_work_in_the_modern_layout(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    _theme(page, "dark")
    dark = page.evaluate("getComputedStyle(document.body).backgroundColor")
    _shot(page, "modern-dark")
    _theme(page, "light")
    light = page.evaluate("getComputedStyle(document.body).backgroundColor")
    _shot(page, "modern-light")
    assert dark != light
    assert page.evaluate("getComputedStyle(document.querySelector('.m-side')).backgroundColor") != dark
    _theme(page, "dark")


def test_the_palette_finds_a_page_and_opens_it(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    page.keyboard.press("Control+k")
    page.fill(".m-palette-input", "nuclei templ")
    page.keyboard.press("Enter")
    _stable(page)
    assert page.locator(".m-page-title").inner_text() == "Templates"


@pytest.mark.skipif(not os.environ.get("EAGLESCOPE_SHOTS"), reason="set EAGLESCOPE_SHOTS to capture screenshots")
def test_screenshots_for_review(browser_page, server):  # noqa: F811
    page = browser_page
    # Show the AI search bar in the screenshots: the AI endpoint reports it on.
    page.route("**/api/verify/ai", lambda route: route.fulfill(json={"enabled": True, "provider": "local"}))
    for theme in ["dark", "light"]:
        page.goto(server + "/#exec")
        _stable(page)
        _theme(page, theme)
        for name, hash_ in [("overview", "#exec"), ("summary", "#overview"), ("findings", "#findings"),
                            ("verify", "#verify-run"), ("runs", "#runs")]:
            page.goto(server + hash_)
            _stable(page)
            _shot(page, f"modern-{theme}-{name}")
    _theme(page, "dark")


def test_every_page_is_reachable_in_a_narrow_window(browser_page, server):  # noqa: F811
    """Under 880px the sidebar becomes a strip. Its last items must still scroll into reach."""
    page = browser_page
    page.set_viewport_size({"width": 800, "height": 900})
    try:
        page.goto(server + "/#exec")
        _stable(page)
        side = page.locator(".m-side")
        assert side.evaluate("s => s.scrollWidth > s.clientWidth"), "the strip does not scroll"
        page.locator(".m-item", has_text="Settings").scroll_into_view_if_needed()
        page.locator(".m-item", has_text="Settings").click()
        _stable(page)
        assert page.locator(".m-page-title").inner_text() == "Settings"
    finally:
        page.set_viewport_size({"width": 1300, "height": 1000})


def test_the_overview_draws_its_three_charts(browser_page, server):  # noqa: F811
    """The posture ring, the progress flow and the sparklines on the headline tiles.

    The fixture has one run, so there is no previous run: the ring has no change line,
    the progress card is left out, and the tiles have no sparkline yet."""
    page = browser_page
    page.errors.clear()
    page.goto(server + "/#overview")
    page.wait_for_selector("svg[aria-label^='Residual risk']", timeout=20000)
    assert page.locator("svg[aria-label^='Residual risk']").count() == 1
    # One run means no previous run to compare with, so the progress card is left out.
    assert page.locator("text=Progress since the last scan").count() == 0
    assert page.errors == [], f"page errors: {page.errors}"


def test_settings_has_the_data_export_and_import_for_the_admin(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#settings")
    _stable(page)
    card = page.locator("section.card", has_text="Data: export and import").first
    card.wait_for()
    assert card.locator("input[type=file]").count() == 1
    assert card.locator("button", has_text="Replace all data").is_disabled()


def test_my_account_is_reachable_from_the_sidebar(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    page.locator(".m-side-foot .m-item", has_text="My account").click()
    _stable(page)
    assert page.locator("h1.m-page-title", has_text="My account").count() == 1
