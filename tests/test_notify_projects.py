"""Per-project notifications: settings, targets, the formats, the automatic send after
an ingest, and the routes the web app uses.

The delivery function is replaced by a recorder, so nothing reaches the network.
"""

from __future__ import annotations

import json
import time

import pytest

# The auth fixtures (client, app, db, cfg) come from test_auth; the notify database
# fixture below is separate, so the two cannot be mixed up.
from test_auth import NEW_PASSWORD, _admin_sign_in, _login, app, cfg, client, db  # noqa: F401  # noqa: F401
from test_notify import FIXTURE, _ingest

from eaglescope import accounts
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.ingest import pipeline
from eaglescope.notify import alerts as A
from eaglescope.notify import config as C
from eaglescope.notify import dispatch, sinks


@pytest.fixture(scope="module")
def ncfg():
    return load_config()


@pytest.fixture()
def nd(tmp_path, ncfg, monkeypatch):
    """A fresh notify database with the sample run's project."""
    monkeypatch.setattr(ncfg, "data_dir", tmp_path)
    conn = connect(tmp_path / "n.sqlite")
    migrate(conn)
    yield conn
    conn.close()


@pytest.fixture()
def posts(monkeypatch):
    """Record every POST instead of sending it."""
    sent: list[tuple[str, dict]] = []

    def fake_post(url, body, timeout, retries, retry_delay):
        sent.append((url, body))
        return True, "HTTP 200"

    monkeypatch.setattr(sinks, "_post", fake_post)
    return sent


def _alert(items, *, project="n", project_id=1, hosts_text=""):
    return A.Alert(project=project, run_key="r", run_id=1, project_id=project_id,
                   items=[A.AlertItem(trigger="new_findings", dedup_key=f"finding:X:{i}",
                                      severity="high", headline=f"Issue {i} {hosts_text}",
                                      detail="detail")
                          for i in range(items)],
                   context={"endpoints": 3, "hosts": 2})


# ── Validation ──────────────────────────────────────────────────────────────

def test_an_unknown_trigger_or_setting_is_refused_not_ignored():
    with pytest.raises(C.NotifyError, match="unknown setting"):
        C.validate_triggers({"new_findings": {"min_severty": "high"}})


def test_thresholds_are_checked():
    with pytest.raises(C.NotifyError, match="min_severity"):
        C.validate_triggers({"new_findings": {"min_severity": "urgent"}})
    with pytest.raises(C.NotifyError, match="between 1 and 100"):
        C.validate_triggers({"worsened": {"min_score_delta": 0}})
    with pytest.raises(C.NotifyError, match="whole number"):
        C.validate_triggers({"posture_drop": {"min_points": "three"}})


def test_custom_values_are_kept_and_missing_ones_take_the_defaults():
    out = C.validate_triggers({"worsened": {"min_score_delta": 40}})
    assert out["worsened"]["min_score_delta"] == 40
    assert out["worsened"]["max_listed"] == 10
    assert out["new_findings"]["min_severity"] == "high"


def test_a_watch_needs_a_name_a_severity_and_products():
    with pytest.raises(C.NotifyError, match="watch name"):
        C.validate_triggers({"product_watch": {"watches": [{"name": "<script>", "products": ["PHP"]}]}})
    good = C.validate_triggers({"product_watch": {"watches": [
        {"name": "Old PHP", "severity": "high", "products": ["PHP<8"]}]}})
    assert good["product_watch"]["watches"][0]["products"] == ["PHP<8"]


def test_a_webhook_must_be_https_except_on_loopback():
    with pytest.raises(C.NotifyError, match="https"):
        C.validate_url("slack", "http://hooks.example.com/x")
    assert C.validate_url("webhook", "http://127.0.0.1:8080/hook") == "http://127.0.0.1:8080/hook"
    assert C.validate_url("slack", "https://hooks.slack.com/services/T/B/x")


def test_a_url_with_credentials_is_refused():
    with pytest.raises(C.NotifyError, match="no credentials"):
        C.validate_url("webhook", "https://user:pass@example.com/hook")


def test_signal_needs_international_numbers_and_recipients():
    with pytest.raises(C.NotifyError, match="international"):
        C.validate_target("signal", "Ops", "http://127.0.0.1:8080",
                          {"sender": "0600000000", "recipients": ["+31600000001"]})
    with pytest.raises(C.NotifyError, match="at least one recipient"):
        C.validate_target("signal", "Ops", "http://127.0.0.1:8080",
                          {"sender": "+31600000000", "recipients": []})
    _, extra = C.validate_target("signal", "Ops", "http://127.0.0.1:8080",
                                 {"sender": "+31600000000", "recipients": "+31600000001, group.abcdefghij"})
    assert extra["recipients"] == ["+31600000001", "group.abcdefghij"]


def test_a_secret_url_is_masked_to_its_host():
    masked = C.mask_url("https://hooks.slack.com/services/T000/B000/SECRETTOKEN123")
    assert masked == "https://hooks.slack.com/…"
    assert "SECRET" not in masked


# ── Storing targets ─────────────────────────────────────────────────────────

def _project_id(conn):
    """The sample project's id, ingesting the sample first if the database is empty."""
    row = conn.execute("SELECT id FROM projects ORDER BY id LIMIT 1").fetchone()
    if row is None:
        _ingest(conn, load_config(), "r1")
        row = conn.execute("SELECT id FROM projects ORDER BY id LIMIT 1").fetchone()
    return row[0]


def test_targets_are_per_project_unique_and_capped(nd):
    pid = _project_id(nd)
    C.add_target(nd, pid, kind="slack", name="Ops", url="https://hooks.slack.com/a")
    with pytest.raises(C.NotifyError, match="already a target"):
        C.add_target(nd, pid, kind="teams", name="Ops", url="https://example.com/t")
    for i in range(C.MAX_TARGETS - 1):
        C.add_target(nd, pid, kind="discord", name=f"D{i}", url="https://discord.com/api/webhooks/x")
    with pytest.raises(C.NotifyError, match="at most"):
        C.add_target(nd, pid, kind="discord", name="Too many", url="https://discord.com/api/webhooks/x")


def test_a_target_can_be_switched_off_and_removed(nd):
    pid = _project_id(nd)
    tid = C.add_target(nd, pid, kind="teams", name="Team", url="https://example.com/t")
    C.update_target(nd, pid, tid, enabled=False)
    assert [t["enabled"] for t in C.settings_for(nd, pid)["targets"]] == [False]
    C.remove_target(nd, pid, tid)
    assert C.settings_for(nd, pid)["targets"] == []


def test_a_target_cannot_be_changed_through_another_project(nd):
    pid = _project_id(nd)
    tid = C.add_target(nd, pid, kind="slack", name="Ops", url="https://hooks.slack.com/a")
    with pytest.raises(C.NotifyError, match="no such target"):
        C.remove_target(nd, pid + 999, tid)


# ── The formats ─────────────────────────────────────────────────────────────

def test_teams_gets_an_adaptive_card_in_a_workflows_wrapper():
    body = sinks.teams_payload(_alert(2))
    assert body["type"] == "message"
    card = body["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    texts = " ".join(b.get("text", "") for b in card["body"])
    assert "Issue 0" in texts and "Issue 1" in texts


def test_teams_says_how_many_items_it_did_not_show():
    body = sinks.teams_payload(_alert(35), max_items=30)
    texts = [b.get("text", "") for b in body["attachments"][0]["content"]["body"]]
    assert any("5 more items not shown" in t for t in texts)


def test_discord_embed_stays_within_discord_limits():
    body = sinks.discord_payload(_alert(400))
    embed = body["embeds"][0]
    assert len(embed["description"]) <= 4096
    assert "cut here" in embed["description"]


def test_signal_posts_to_the_bridge_once_per_message():
    url, body = sinks.signal_payload(_alert(1), {
        "url": "http://127.0.0.1:8080/", "sender": "+31600000000",
        "recipients": ["+31600000001", "+31600000002"]})
    assert url == "http://127.0.0.1:8080/v2/send"
    assert body["number"] == "+31600000000"
    assert body["recipients"] == ["+31600000001", "+31600000002"]
    assert "Issue 0" in body["message"]


def test_each_kind_is_sent_to_its_own_endpoint(posts):
    alert = _alert(1)
    cfg = {"delivery": {"timeout": 1, "retries": 0, "retry_delay": 0}}  # noqa: F811
    for kind, url in [("teams", "https://example.com/teams"),
                      ("discord", "https://discord.com/api/webhooks/1/x"),
                      ("slack", "https://hooks.slack.com/services/x")]:
        sinks.deliver(alert, {"kind": kind, "url": url, "name": kind}, cfg)
    assert [u for u, _ in posts] == ["https://example.com/teams",
                                     "https://discord.com/api/webhooks/1/x",
                                     "https://hooks.slack.com/services/x"]


def test_redaction_reaches_every_new_kind(posts):
    """The redaction step runs before any format, so a channel asked to hide hostnames
    gets none of them, whatever the format."""
    alert = _alert(1, hosts_text="secret.internal.example")
    cfg = {"delivery": {"timeout": 1, "retries": 0, "retry_delay": 0}}  # noqa: F811
    sinks.deliver(alert, {"kind": "teams", "url": "https://example.com/t", "name": "t",
                          "redact": True}, cfg, known_hosts=["secret.internal.example"])
    assert posts and "secret.internal.example" not in json.dumps(posts[-1][1])


# ── The automatic path ──────────────────────────────────────────────────────

def _enable(conn, pid, *, webhook=True):
    C.save_settings(conn, pid, enabled=True, triggers={})
    if webhook:
        C.add_target(conn, pid, kind="webhook", name="Hook", url="https://hooks.example.com/a")


def test_nothing_is_sent_while_notifications_are_off(nd, ncfg, tmp_path, posts):
    """Ingesting a second run must not post when the project has not switched
    notifications on: that is the default, for every project."""
    _ingest(nd, ncfg, "r1")
    _ingest(nd, ncfg, "r2", path=_mutated_copy(tmp_path))
    assert posts == []
    assert nd.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 0


def test_an_ingest_sends_when_switched_on_and_not_twice(nd, ncfg, tmp_path, posts):
    first = _ingest(nd, ncfg, "r1")
    pid = first.project_id
    _enable(nd, pid)
    second_path = _mutated_copy(tmp_path)
    second = _ingest(nd, ncfg, "r2", path=second_path)
    assert second.run_id
    hooks = [body for url, body in posts if url == "https://hooks.example.com/a"]
    assert len(hooks) == 1, "the ingest sent exactly one message"
    assert hooks[0]["items"], "the message says which issues were found"
    ledger = nd.execute("SELECT COUNT(*) FROM notifications WHERE status = 'sent'").fetchone()[0]
    assert ledger > 0
    # Running the hook again for the same run posts nothing new: the ledger holds.
    dispatch.after_ingest(nd, ncfg, second.run_id)
    assert len([u for u, _ in posts if u == "https://hooks.example.com/a"]) == 1


def test_a_failed_send_is_recorded_and_does_not_fail_the_ingest(nd, ncfg, tmp_path, monkeypatch):  # noqa: E501
    first = _ingest(nd, ncfg, "r1")
    _enable(nd, first.project_id)
    monkeypatch.setattr(sinks, "_post", lambda *a, **k: (False, "HTTP 500"))
    second = _ingest(nd, ncfg, "r2", path=_mutated_copy(tmp_path))
    assert second.run_id, "the run is stored even though the webhook failed"
    failed = nd.execute("SELECT status, error FROM notifications WHERE status = 'failed'").fetchall()
    assert failed and failed[0]["error"] == "HTTP 500"


def _mutated_copy(tmp_path):
    import csv as _csv
    with FIXTURE.open(newline="", encoding="utf-8") as fh:
        reader = _csv.DictReader(fh)
        fields = reader.fieldnames
        rows = list(reader)
    for row in rows:
        if row.get("cdn_name") == "cloudflare":
            row["cdn_name"] = ""
            row["cdn_type"] = ""
            row["cdn"] = "false"
    path = tmp_path / f"second-{time.time_ns()}.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = _csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return path


# ── The routes ──────────────────────────────────────────────────────────────

def _csrf_headers(client):  # noqa: F811
    return {"X-CSRF-Token": client.get("/api/auth/status").get_json()["csrf"]}


def test_an_admin_sets_triggers_and_adds_a_masked_target(client, app, db, cfg, tmp_path, posts):  # noqa: F811
    _project_row(client, app, db, cfg)
    headers = _csrf_headers(client)
    body = {"enabled": True, "triggers": {"new_findings": {"min_severity": "critical"}}}
    assert client.put("/api/projects/n/notify", json=body, headers=headers).status_code == 200
    created = client.post("/api/projects/n/notify/targets", headers=headers, json={
        "kind": "slack", "name": "Ops", "url": "https://hooks.slack.com/services/T/B/SECRETXYZ"})
    assert created.status_code == 201
    listed = client.get("/api/projects/n/notify").get_json()
    assert listed["enabled"] is True
    assert listed["triggers"]["new_findings"]["min_severity"] == "critical"
    assert "SECRETXYZ" not in json.dumps(listed), "the webhook path is never returned"
    assert listed["targets"][0]["url"] == "https://hooks.slack.com/…"


def test_the_webhook_secret_is_not_written_to_the_audit_log(client, app, db, cfg):  # noqa: F811
    _project_row(client, app, db, cfg)
    headers = _csrf_headers(client)
    client.post("/api/projects/n/notify/targets", headers=headers, json={
        "kind": "teams", "name": "Team", "url": "https://example.com/workflows/SECRETQ9"})
    audit = " ".join(str(tuple(r)) for r in db.execute("SELECT * FROM audit_events"))
    assert "SECRETQ9" not in audit
    assert "notify.target.add" in audit


def test_a_viewer_can_read_but_not_change(client, app, db, cfg):  # noqa: F811
    _project_row(client, app, db, cfg)
    accounts.create_user(db, username="vic", password=NEW_PASSWORD, role="viewer", must_change=False)
    _sign_out(client)
    enrol = _login(client, "vic", NEW_PASSWORD).get_json()
    db.execute("UPDATE users SET totp_last_step = -1 WHERE username = 'vic'")
    db.commit()
    client.post("/api/auth/login", json={"username": "vic", "password": NEW_PASSWORD,
                "code": accounts.totp_at(enrol["secret"], int(time.time() // 30))})
    headers = _csrf_headers(client)
    assert client.get("/api/projects/n/notify").status_code == 200
    assert client.put("/api/projects/n/notify", json={"enabled": True}, headers=headers).status_code == 403
    assert client.post("/api/projects/n/notify/targets", headers=headers, json={
        "kind": "slack", "name": "X", "url": "https://hooks.slack.com/a"}).status_code == 403


def test_a_test_message_reaches_one_target_and_is_not_recorded(client, app, db, cfg, posts):  # noqa: F811
    _project_row(client, app, db, cfg)
    headers = _csrf_headers(client)
    tid = client.post("/api/projects/n/notify/targets", headers=headers, json={
        "kind": "discord", "name": "D", "url": "https://discord.com/api/webhooks/1/x"}).get_json()["id"]
    result = client.post(f"/api/projects/n/notify/targets/{tid}/test", headers=headers).get_json()
    assert result["ok"] is True
    assert posts and "Test message" in json.dumps(posts[-1][1])
    assert db.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 0


def test_a_bad_setting_is_refused_with_its_reason(client, app, db, cfg):  # noqa: F811
    _project_row(client, app, db, cfg)
    headers = _csrf_headers(client)
    response = client.put("/api/projects/n/notify", headers=headers,
                          json={"enabled": True, "triggers": {"worsened": {"min_score_delta": 500}}})
    assert response.status_code == 400
    assert "between 1 and 100" in response.get_json()["error"]


def _sign_out(client):  # noqa: F811
    csrf = client.get("/api/auth/status").get_json()["csrf"]
    client.post("/api/auth/logout", json={}, headers={"X-CSRF-Token": csrf})


def _project_row(client, app, db, cfg):  # noqa: F811
    """Sign in as the first admin and make a project called 'n' with one run."""
    _admin_sign_in(client, app, db, username="alice")
    pipeline.ingest(db, cfg, FIXTURE, project="n", label="r1", allow_incomplete=True,
                    allow_drift=True, keep_raw=False)
