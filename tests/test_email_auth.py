"""SPF, DKIM and DMARC of typed domains: the rules, the scan step, the stored result and the API."""
from __future__ import annotations

from pathlib import Path

import pytest
from _auth_helpers import bearer_for_admin

from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.scan import email_auth, options, plan

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


# ── the rules ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("record, qualifier", [
    ("v=spf1 include:_spf.google.com -all", "-"),
    ("v=spf1 ip4:192.0.2.1 ~all", "~"),
    ("v=spf1 ip4:192.0.2.1 ?all", "?"),
    ("v=spf1 a mx include:x.example all", "+"),   # a bare `all` means +all
    ("v=spf1 ip4:192.0.2.1", None),                # no all term: neutral by default
])
def test_the_spf_all_term_is_read_with_its_qualifier(record, qualifier):
    assert email_auth.parse_spf([record])["all"] == qualifier


def test_a_bare_a_or_mx_term_is_a_lookup_but_the_all_term_is_not():
    spf = email_auth.parse_spf(["v=spf1 a mx -a:host.example ~mx include:x.example all"])
    assert spf["lookups"] == 5   # a, mx, -a:, ~mx and include:; the bare all is not one


def test_more_than_ten_lookups_is_a_problem():
    terms = " ".join(f"include:p{i}.example" for i in range(11))
    spf = email_auth.parse_spf([f"v=spf1 {terms} -all"])
    assert spf["lookups"] == 11
    assert any("lookups" in p for p in spf["problems"])


def test_two_spf_records_are_a_problem():
    spf = email_auth.parse_spf(["v=spf1 -all", "v=spf1 ~all"])
    assert any("more than one SPF" in p for p in spf["problems"])


def test_text_that_is_not_an_spf_record_is_not_one():
    assert email_auth.parse_spf(["google-site-verification=abc"]) is None


def test_dmarc_policy_and_percentage_are_read():
    dmarc = email_auth.parse_dmarc(["v=DMARC1; p=quarantine; pct=50; sp=none; rua=mailto:a@b.example"])
    assert dmarc["policy"] == "quarantine"
    assert dmarc["pct"] == 50
    assert dmarc["subdomain_policy"] == "none"
    assert dmarc["reports"] is True


def test_a_dmarc_record_without_a_valid_policy_is_a_problem():
    dmarc = email_auth.parse_dmarc(["v=DMARC1; p=maybe"])
    assert dmarc["policy"] is None
    assert any("no valid policy" in p for p in dmarc["problems"])


def test_dkim_is_found_only_under_the_common_selectors():
    answers = {"google._domainkey.example.nl": ["v=DKIM1; k=rsa; p=MIIB"],
               "private-sel._domainkey.example.nl": ["v=DKIM1; p=MIIB"],
               "s1._domainkey.example.nl": ["v=spf1 -all"]}
    dkim = email_auth.dkim_found(answers)
    assert dkim["selectors"] == ["google"]          # private-sel is not a common selector
    assert dkim["tried"] == len(email_auth.DKIM_SELECTORS)


def test_a_strict_domain_with_reject_gets_no_mail_findings_except_unseen_dkim():
    result = email_auth.build("example.nl", {
        "example.nl": ["v=spf1 include:_spf.google.com -all"],
        "_dmarc.example.nl": ["v=DMARC1; p=reject"],
        "google._domainkey.example.nl": ["v=DKIM1; p=MIIB"],
    })
    assert result["findings"] == []


def test_a_domain_with_no_records_gets_the_missing_findings():
    ids = [f["id"] for f in email_auth.build("example.nl", {})["findings"]]
    assert "spf-missing" in ids and "dmarc-missing" in ids and "dkim-unseen" in ids


def test_an_open_spf_and_a_monitor_only_dmarc_are_named():
    result = email_auth.build("example.nl", {
        "example.nl": ["v=spf1 +all"], "_dmarc.example.nl": ["v=DMARC1; p=none"]})
    ids = {f["id"]: f["severity"] for f in result["findings"]}
    assert ids["spf-open"] == "high"
    assert ids["dmarc-monitor"] == "low"


def test_a_soft_spf_is_an_info_finding_and_a_strict_one_is_not():
    soft = email_auth.build("example.nl", {"example.nl": ["v=spf1 ip4:192.0.2.1 ~all"],
                                           "_dmarc.example.nl": ["v=DMARC1; p=reject"]})
    assert {f["id"]: f["severity"] for f in soft["findings"]}["spf-soft"] == "info"
    strict = email_auth.build("example.nl", {"example.nl": ["v=spf1 ip4:192.0.2.1 -all"],
                                             "_dmarc.example.nl": ["v=DMARC1; p=reject"],
                                             "google._domainkey.example.nl": ["v=DKIM1; p=MIIB"]})
    assert strict["findings"] == []


def test_every_query_name_is_the_domain_dmarc_and_each_selector():
    names = email_auth.query_names("example.nl")
    assert names[0] == "example.nl" and names[1] == "_dmarc.example.nl"
    assert len(names) == 2 + len(email_auth.DKIM_SELECTORS)


# ── the scan option and its plan step ────────────────────────────────────────

def test_the_option_round_trips_and_is_off_by_default():
    assert options.parse({"domains": ["example.nl"], "authorised": True}).email_auth is False
    on = options.parse({"domains": ["example.nl"], "email_auth": True, "authorised": True})
    assert on.as_dict()["email_auth"] is True


def test_the_plan_names_the_step_and_its_third_party_when_on():
    payload = {"domains": ["example.nl"], "email_auth": True, "authorised": True}
    steps = [s for s in plan.build(payload)["steps"] if s["name"].startswith("Email authentication")]
    assert len(steps) == 1
    assert steps[0]["touches_targets"] is False
    assert "name servers" in steps[0]["third_party"]


def test_no_email_step_when_the_option_is_off():
    steps = plan.build({"domains": ["example.nl"], "authorised": True})["steps"]
    assert not [s for s in steps if "Email" in s["name"]]


# ── storage and the API ──────────────────────────────────────────────────────

@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def seeded(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    corr = {"collectors": {}, "email_auth": {
        "example.nl": email_auth.build("example.nl", {
            "example.nl": ["v=spf1 +all"], "_dmarc.example.nl": ["v=DMARC1; p=none"]}),
    }}
    pipeline.ingest(conn, cfg, FIXTURE, project="mail-test", label="seed",
                    allow_incomplete=True, allow_drift=True, correlation=corr)
    run_id = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0]
    yield conn, run_id
    conn.close()


def test_the_result_is_stored_for_the_run(seeded):
    conn, run_id = seeded
    row = conn.execute("SELECT spf_json, dmarc_json FROM domain_email_auth WHERE run_id = ? "
                       "AND domain = 'example.nl'", (run_id,)).fetchone()
    assert row is not None
    assert "+" in row["spf_json"]


@pytest.fixture()
def client(cfg, seeded):
    from eaglescope.server import create_app
    application = create_app(cfg)
    application.config["TESTING"] = True
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        yield c


def test_the_api_returns_each_typed_domain_with_its_findings(client):
    res = client.get("/api/email-auth?project=mail-test")
    assert res.status_code == 200
    body = res.get_json()
    assert [d["domain"] for d in body["domains"]] == ["example.nl"]
    ids = {f["id"] for f in body["domains"][0]["findings"]}
    assert "spf-open" in ids


def test_the_api_without_a_run_says_so(cfg):
    from eaglescope.server import create_app
    application = create_app(cfg)
    application.config["TESTING"] = True
    with application.test_client() as c:
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {bearer_for_admin(cfg)}"
        res = c.get("/api/email-auth?project=nothing-here")
    assert res.status_code == 404


def test_the_scan_form_offers_the_check_and_the_all_in_level_turns_it_on():
    js = (Path(__file__).parent.parent / "eaglescope" / "static" / "app" / "scan.js").read_text(encoding="utf-8")
    assert "Email records: SPF, DKIM and DMARC (DNS only, opt-in)" in js
    all_in = js[js.index("id: 'all-in'"):]
    all_in = all_in[:all_in.index("},\n];")]
    assert "emailAuth: true" in all_in
    standard = js[js.index("id: 'standard'"):js.index("id: 'thorough'")]
    assert "emailAuth: false" in standard
