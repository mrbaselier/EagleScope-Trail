"""Three passive or DNS-only discovery sources: the Wayback Machine, cloud services
named by DNS records, and name permutations. Nothing here touches the network: the
Wayback fetch is injected, and dnsx is a fake script on PATH."""
from __future__ import annotations

import json
import re
import stat
from pathlib import Path

import pytest
from test_ui_smoke import _settle, browser_page, cfg, server, token  # noqa: F401

from eaglescope.scan import discovery, plan, tools
from eaglescope.scan import options as opts
from eaglescope.scan.runner import PERMUTATION, WAYBACK, ScanRun


def _payload(**extra):
    return {"domains": ["example.com"], "subfinder": False, "authorised": True, **extra}


def _rec(host, *ips):
    return json.dumps({"host": host, "a": list(ips)}) + "\n"


def _fake_dnsx(directory: Path, routes: dict[str, str]) -> str:
    """A dnsx stand-in. Each key is a token from the input or wordlist path the runner
    uses; the output is that route's text, or nothing when no route matches."""
    lines = ["#!/bin/sh", 'args="$*"']
    for key, text in routes.items():
        (directory / f"route_{key}.jsonl").write_text(text, encoding="utf-8")
        lines.append(f'case "$args" in *{key}*) cat "{directory}/route_{key}.jsonl" ;; esac')
    script = directory / "dnsx"
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


def _use_dnsx(monkeypatch, fake: str) -> None:
    monkeypatch.setattr(tools, "find", lambda name: fake if name == "dnsx" else None)


class _Response:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=None):
        return self._body if size is None else self._body[:size]


# ── Wayback Machine ────────────────────────────────────────────────────────

def test_wayback_keeps_only_hosts_under_the_domain_and_skips_the_header():
    body = json.dumps([["original"], ["https://shop.example.com/a?b=1"],
                       ["http://evil.example.org/"], ["notaurl"], ["https://EXAMPLE.com/x"]])
    names, truncated = discovery.wayback_names("example.com", fetch=lambda url: body)
    assert names == {"shop.example.com", "example.com"}
    assert truncated is False


def test_wayback_reports_when_the_archive_had_more_than_it_sent():
    body = json.dumps([["original"], ["https://a.example.com/"], ["https://b.example.com/"]])
    _, truncated = discovery.wayback_names("example.com", fetch=lambda url: body, limit=2)
    assert truncated is True


def test_an_empty_archive_answer_is_no_names():
    assert discovery.wayback_names("example.com", fetch=lambda url: "") == (set(), False)
    assert discovery.wayback_names("example.com", fetch=lambda url: "[]") == (set(), False)


def test_a_domain_that_is_not_a_plain_name_never_reaches_the_query():
    called = []
    for bad in ("example.com&evil=1", "exa mple.com", "localhost", "10.0.0.1/24", "a/b.com"):
        with pytest.raises(discovery.DiscoveryError):
            discovery.wayback_names(bad, fetch=lambda url: called.append(url) or "[]")
    assert called == []


def test_a_wayback_answer_that_is_not_json_is_refused():
    with pytest.raises(discovery.DiscoveryError, match="not JSON"):
        discovery.wayback_names("example.com", fetch=lambda url: "<html>busy</html>")


def test_a_wayback_answer_of_the_wrong_shape_is_refused():
    with pytest.raises(discovery.DiscoveryError, match="unexpected shape"):
        discovery.wayback_names("example.com", fetch=lambda url: '{"error": 1}')


def test_an_oversized_answer_is_refused_not_read_whole(monkeypatch):
    monkeypatch.setattr(discovery.urllib.request, "urlopen", lambda req, timeout=None: _Response(b"x" * 100))
    with pytest.raises(discovery.DiscoveryError, match="more than 10 bytes"):
        discovery._get("https://example.invalid/", service="test", max_bytes=10)


# ── cloud services named by DNS records ─────────────────────────────────────

def test_mail_and_verification_records_name_their_services():
    assert discovery.saas_footprint(["google-site-verification=abc"],
                                    ["10 aspmx.l.google.com."]) == ["Google Workspace"]
    assert discovery.saas_footprint(["v=spf1 include:spf.protection.outlook.com -all"],
                                    ["0 example-com.mail.protection.outlook.com."]) == ["Microsoft 365"]


def test_matching_ignores_case_and_a_plain_record_names_nothing():
    assert discovery.saas_footprint(["V=SPF1 INCLUDE:SENDGRID.NET ~ALL"], []) == ["SendGrid"]
    assert discovery.saas_footprint(["v=spf1 -all"], ["0 ."]) == []


def test_several_services_come_back_sorted_once_each():
    out = discovery.saas_footprint(["slack-domain-verification=x", "atlassian-domain-verification=y",
                                    "include:servers.mcsv.net"], ["10 pphosted.com."])
    assert out == ["Atlassian", "Mailchimp", "Proofpoint", "Slack"]


# ── name permutations ───────────────────────────────────────────────────────

def test_labels_are_the_label_directly_under_the_domain():
    names = ["a.b.example.com", "api.example.com", "example.com", "other.org", "x.example.com.org"]
    assert discovery.labels_under("example.com", names) == {"b", "api"}


def test_permutations_try_bare_affixes_first_and_then_combinations():
    words = discovery.permutation_words(["api"])
    assert words[:3] == ["dev", "test", "stage"]
    assert "dev-api" in words and "api-dev" in words
    assert all("." not in w and len(w) <= 63 for w in words)


def test_permutations_are_capped_and_never_invalid_labels():
    words = discovery.permutation_words(["web", "shop", "bad_label!"], limit=30)
    assert len(words) == 30 and len(set(words)) == 30
    assert not any("!" in w or "_" in w for w in words)
    assert len(discovery.permutation_words([str(i) for i in range(500)])) == discovery.PERMUTATION_LIMIT


# ── options and the plan ────────────────────────────────────────────────────

def test_the_three_sources_are_off_unless_asked_and_round_trip():
    base = opts.parse(_payload())
    assert (base.wayback, base.saas_dns, base.permutations) == (False, False, False)
    on = opts.parse(_payload(wayback=True, saas_dns=True, permutations=True))
    assert (on.wayback, on.saas_dns, on.permutations) == (True, True, True)
    again = opts.parse(on.as_dict())
    assert (again.wayback, again.saas_dns, again.permutations) == (True, True, True)


def test_the_plan_states_who_receives_each_source():
    steps = plan.build(_payload(wayback=True, saas_dns=True, permutations=True))["steps"]
    by = {s["name"]: s for s in steps}
    wb = by["Wayback Machine (old URLs)"]
    assert wb["touches_targets"] is False and "Internet Archive" in wb["third_party"]
    saas = by["Cloud services from DNS records"]
    assert saas["touches_targets"] is False and saas["third_party"] is None
    perm = by["Name permutations (manual)"]
    assert perm["touches_targets"] is True and "name servers" in perm["third_party"]
    assert f"{discovery.PERMUTATION_RATE} queries a second" in perm["detail"]


def test_none_of_the_sources_appear_in_a_default_plan():
    names = [s["name"] for s in plan.build(_payload())["steps"]]
    assert not any(n.startswith(("Wayback", "Cloud services", "Name permutations")) for n in names)


# ── the runner ──────────────────────────────────────────────────────────────

def test_wayback_names_are_probed_only_when_they_still_resolve(tmp_path, monkeypatch):
    monkeypatch.setattr(discovery, "wayback_names",
                        lambda domain, **k: ({"shop.example.com", "gone.example.com"}, False))
    fake = _fake_dnsx(tmp_path, {"wayback_resolve": _rec("shop.example.com", "10.1.1.1")})
    _use_dnsx(monkeypatch, fake)
    run = ScanRun(opts.parse(_payload(wayback=True)))
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    found = run._wayback_names(scan_dir)
    assert found == {"shop.example.com"}
    assert run._found_by["shop.example.com"] == {WAYBACK}
    assert "gone.example.com" not in run._found_by


def test_a_failed_wayback_lookup_is_noted_and_the_scan_goes_on(tmp_path, monkeypatch):
    def boom(domain, **k):
        raise discovery.DiscoveryError("Wayback Machine unreachable: timed out")
    monkeypatch.setattr(discovery, "wayback_names", boom)
    _use_dnsx(monkeypatch, _fake_dnsx(tmp_path, {}))
    run = ScanRun(opts.parse(_payload(wayback=True)))
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    assert run._wayback_names(scan_dir) == set()
    assert run._discovery["wayback"]["ran"] is True


def test_permutations_find_only_names_under_the_domain_and_use_known_labels(tmp_path, monkeypatch):
    fake = _fake_dnsx(tmp_path, {
        # Matches the wordlist file name only: the pytest folder name contains "permutations_".
        "permutations_0.txt": _rec("dev-api.example.com", "10.2.2.2") + _rec("api-dev.example.org", "10.2.2.3"),
    })
    _use_dnsx(monkeypatch, fake)
    run = ScanRun(opts.parse(_payload(permutations=True)))
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    found = run._permutations(scan_dir, ["api.example.com", "portal.example.com"])
    assert found == {"dev-api.example.com"}
    assert run._found_by["dev-api.example.com"] == {PERMUTATION}
    words = (scan_dir / "permutations_0.txt").read_text(encoding="utf-8").split()
    assert "dev-api" in words and "portal-dev" in words
    assert not any("." in w for w in words), "guesses are labels, never full names"


def test_saas_footprint_is_stored_per_domain_and_adds_no_hosts(tmp_path, monkeypatch):
    record = json.dumps({"host": "example.com", "txt": ["google-site-verification=abc"],
                         "mx": ["10 aspmx.l.google.com."]}) + "\n"
    _use_dnsx(monkeypatch, _fake_dnsx(tmp_path, {"saas_domains": record}))
    run = ScanRun(opts.parse(_payload(saas_dns=True)))
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    run._saas_footprint(scan_dir)
    assert run._saas == {"example.com": ["Google Workspace"]}
    assert run._found_by == {}
    assert run._discovery["saas_dns"]["ran"] is True


# ── the scan form ───────────────────────────────────────────────────────────

FORM_LABELS = (
    "Old URLs from the Wayback Machine (PASSIVE, opt-in)",
    "Cloud services named in DNS records (PASSIVE DNS only, opt-in)",
    "Names built from known ones, such as dev-api (ACTIVE, opt-in)",
)


def test_the_served_scan_form_offers_the_three_sources(server):  # noqa: F811
    """The form script the browser loads names all three sources. This runs everywhere."""
    import urllib.request
    with urllib.request.urlopen(server + "/static/app/scan.js", timeout=20) as response:
        body = response.read().decode("utf-8")
    for label in FORM_LABELS:
        assert label in body, f"missing from scan.js: {label}"
    for name in ("wayback", "saas_dns", "permutations"):
        assert re.search(rf"\b{name}\b", body), f"payload field missing: {name}"


def test_the_rendered_form_starts_with_the_three_sources_unticked(browser_page, server):  # noqa: F811
    page = browser_page
    _settle(page, server, "#runs")
    # The form draws after the scanner check returns. Wait for the network to go quiet, then for the form,
    # instead of a fixed pause that a busy run can overtake.
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(300)
    if page.locator("text=The scanners are not installed here").count():
        pytest.skip("the scan form is shown only when the scanners are installed on this host")
    page.locator("label.facet-row", has_text=FORM_LABELS[0]).first.wait_for(timeout=15000)
    for label in FORM_LABELS:
        box = page.locator("label.facet-row", has_text=label).locator("input[type=checkbox]")
        assert box.count() == 1, f"missing: {label}"
        assert box.is_checked() is False, f"should start unticked: {label}"
    assert page.errors == [], f"page errors: {page.errors}"


def test_every_trend_group_has_a_field_change_list():
    """Since Last Scan drew 'fieldChanges is undefined' for the Scan health group, which had
    no list. Each group key in the page must have one."""
    from pathlib import Path
    js = Path(__file__).resolve().parents[1] / "eaglescope" / "static" / "app" / "history.js"
    text = js.read_text(encoding="utf-8")
    groups = re.findall(r"\{ key: '([a-z_]+)', title:", text)
    assert groups, "no trend groups found"
    block = re.search(r"const byCategory = \{([^}]*)\}", text).group(1)
    for key in groups:
        assert re.search(rf"\b{key}\s*:", block), f"byCategory has no list for trend group {key!r}"


def test_all_in_checks_every_box_except_brute_force_and_the_others_do_not():
    """The scan levels in scan.js: All-in turns on every source; Standard, Thorough and Deep
    leave the three discovery sources off, and brute force is in no level."""
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / "eaglescope" / "static" / "app" / "scan.js"
            ).read_text(encoding="utf-8")
    presets = dict(re.findall(r"id: '([a-z-]+)', label: '[^']*',.*?values: \{([^}]*)\}", text, re.S))
    assert set(presets) == {"standard", "thorough", "deep", "all-in"}
    for key in ("shodanInternetdb", "deepFingerprint", "screenshots", "wayback", "saasDns", "permutations"):
        assert re.search(rf"{key}: true", presets["all-in"]), f"All-in must turn on {key}"
    assert "brute" not in presets["all-in"].lower()
    for level in ("standard", "thorough", "deep"):
        for key in ("wayback", "saasDns", "permutations"):
            assert re.search(rf"{key}: false", presets[level]), f"{level} must leave {key} off"
