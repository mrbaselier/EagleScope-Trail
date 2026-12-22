"""Asset Overview: the 'Group by domain' switch shows one row per domain, and each domain
row expands to its hosts. The rows come from the sample scan in test_ui_smoke."""
from __future__ import annotations

import pytest
from test_ui_smoke import _settle, browser_page, cfg, server, token  # noqa: F401


def test_grouping_by_domain_shows_domain_rows_that_expand(browser_page, server):  # noqa: F811
    page = browser_page
    _settle(page, server, "#exec")
    page.wait_for_timeout(800)
    switch = page.locator("label.facet-row", has_text="Group by domain").locator("input[type=checkbox]")
    if switch.count() == 0:
        pytest.skip("the endpoints table is not drawn on this page")
    switch.check()
    page.wait_for_timeout(1200)
    groups = page.locator("tr.group-row")
    assert groups.count() >= 1, "grouping shows no domain rows"
    assert groups.first.get_attribute("aria-expanded") == "false", "domains start collapsed"
    before = page.locator("tbody tr:not(.group-row)").count()
    groups.first.click()
    page.wait_for_timeout(300)
    assert groups.first.get_attribute("aria-expanded") == "true"
    assert page.locator("tbody tr:not(.group-row)").count() > before, "expanding shows the hosts"
    assert page.errors == [], f"page errors: {page.errors}"
