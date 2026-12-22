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


def test_a_domain_row_shows_its_spf_dkim_and_dmarc_summary(browser_page, server, cfg):  # noqa: F811
    from eaglescope.db.connection import connect
    from eaglescope.ingest import store
    from eaglescope.scan import email_auth

    conn = connect(cfg.db_path)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    store.insert_email_auth(conn, run_id, {"example.com": email_auth.build("example.com", {
        "example.com": ["v=spf1 include:_spf.google.com -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
        "google._domainkey.example.com": ["v=DKIM1; p=MIIB"]})})
    conn.commit()
    conn.close()

    page = browser_page
    _settle(page, server, "#exec")
    page.wait_for_timeout(800)
    # The browser page is shared between tests and the URL hash changes without a reload, so the
    # switch may still be on from an earlier test. Turn it off and on again to fetch the summary.
    switch = page.locator("label.facet-row", has_text="Group by domain").locator("input[type=checkbox]")
    if switch.is_checked():
        switch.uncheck()
        page.wait_for_timeout(300)
    switch.check()
    row = page.locator("tr.group-row", has_text="example.com").first
    # The summary arrives with its own request, so wait for its first chip rather than a fixed pause.
    row.locator(".chip", has_text="SPF").first.wait_for(timeout=8000)
    text = row.inner_text()
    assert "SPF strict (-all)" in text, text
    assert "DMARC reject" in text, text
    assert "DKIM found (google)" in text, text
    assert page.errors == [], f"page errors: {page.errors}"
