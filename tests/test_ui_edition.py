"""The EagleScope Trail banner and its greyed-out menu items. These run in the Trail build only."""

from __future__ import annotations

import pytest
from test_ui_smoke import _stable, browser_page, cfg, server, token  # noqa: F401

from eaglescope import edition

TRAIL_BANNER = ("You are using EagleScope Trail. Advanced options, Unlimited domains, Nuclei checks, "
                "security scans and management reports are available in EagleScope Pro.")
# Shown greyed out in the Trail: Pro features that are visible but cannot be opened.
GREYED = ["Agreements", "Schedules", "Run checks", "History", "Templates", "QuickScan",
          "Security Scan Reports", "EASM Reports", "Screenshots"]
# The pages the Trail keeps working.
OPEN = ["Overview", "Asset Overview", "Software", "All issues", "Since last scan",
        "Newly discovered", "Scans & projects", "What was collected", "How scoring works", "Docs",
        "AdvancedScan"]

pytestmark = pytest.mark.skipif(edition.IS_PRO, reason="EagleScope Trail only")


def _item(page, label):
    return page.locator(".m-side .m-item", has_text=label).first


def test_the_trail_banner_sits_on_every_page(browser_page, server):  # noqa: F811
    page = browser_page
    for hash_ in ("#exec", "#docs", "#findings"):
        page.goto(server + "/" + hash_)
        _stable(page)
        page.wait_for_selector(".trail-banner")
        assert page.locator(".trail-banner").inner_text().strip() == TRAIL_BANNER


def test_the_trail_greys_out_pro_items_and_keeps_the_rest_open(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    for label in GREYED:
        assert "is-locked" in (_item(page, label).get_attribute("class") or ""), f"{label} should be greyed"
    for label in OPEN:
        assert "is-locked" not in (_item(page, label).get_attribute("class") or ""), f"{label} should be open"


def test_a_greyed_item_does_not_open(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#exec")
    _stable(page)
    # aria-disabled items refuse a normal click; force it, then check that nothing opened
    _item(page, "QuickScan").click(force=True)
    page.wait_for_timeout(400)
    assert page.url.endswith("#exec"), page.url


def test_trail_settings_says_to_use_pro(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/#settings")
    _stable(page)
    page.get_by_text("Trail version: use EagleScope Pro for full features.").wait_for(timeout=15000)
