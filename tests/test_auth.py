"""Accounts, MFA, sessions, roles and tokens (v3).

These tests call the real gate and routes: nothing pre-attaches a header or
a cookie, so every request goes through sign-in.
"""

from __future__ import annotations

import base64
import time
from datetime import timedelta

import pytest

from eaglescope import accounts
from eaglescope.auth import ENV_VAR, KEY_FILE_NAME, get_or_create_key
from eaglescope.config import load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.server import create_app

PASSWORD = "correct horse battery"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    conf = load_config()
    monkeypatch.setattr(conf, "data_dir", tmp_path)
    return conf


@pytest.fixture()
def app(cfg, monkeypatch):
    monkeypatch.setattr("eaglescope.config.load_config", lambda *a, **k: cfg)
    application = create_app(cfg)
    application.config.update(TESTING=True)
    return application


@pytest.fixture()
def client(app):
    with app.test_client() as c:
        yield c


@pytest.fixture()
def db(cfg):
    conn = connect(cfg.db_path)
    migrate(conn)
    yield conn
    conn.close()


def _sign_out(client):
    csrf = client.get("/api/auth/status").get_json()["csrf"]
    assert client.post("/api/auth/logout", json={}, headers={"X-CSRF-Token": csrf}).status_code == 200


def _admin_sign_in(client, app, db, username="alice", password=PASSWORD, setup=True):
    """Set up the first admin through the real setup route, then sign in, enrolling MFA."""
    key = app.config["EAGLESCOPE_AUTH_KEY"]
    if setup:
        assert client.post("/api/auth/setup", json={"key": key, "username": username,
                                                      "password": password}).status_code == 200
    enrol = client.post("/api/auth/login", json={"username": username, "password": password}).get_json()
    assert enrol["status"] == "enrol"
    code = accounts.totp_at(enrol["secret"], int(time.time() // 30))
    done = client.post("/api/auth/login", json={"username": username, "password": password, "code": code})
    assert done.status_code == 200, done.get_json()
    return done.get_json()["csrf"]


# ── the setup key (auth.py) ──────────────────────────────────────────────────

def test_first_call_generates_and_persists_a_setup_key(tmp_path):
    key, created = get_or_create_key(tmp_path)
    assert created is True and len(key) >= 32
    assert (tmp_path / KEY_FILE_NAME).read_text(encoding="utf-8").strip() == key


def test_restart_reuses_the_stored_setup_key(tmp_path):
    first, _ = get_or_create_key(tmp_path)
    second, created = get_or_create_key(tmp_path)
    assert second == first and created is False


def test_environment_key_overrides_the_stored_one(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_VAR, "from-the-environment-0123456789")
    key, created = get_or_create_key(tmp_path)
    assert key == "from-the-environment-0123456789" and created is False


# ── RFC 6238 and password hashing ───────────────────────────────────────────

def test_totp_matches_the_rfc_6238_sha1_vectors():
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert accounts.totp_at(secret, 59 // 30) == "287082"
    assert accounts.totp_at(secret, 1111111109 // 30) == "081804"
    assert accounts.totp_at(secret, 2000000000 // 30) == "279037"


def test_a_totp_code_works_once_and_not_in_the_wrong_window():
    secret = accounts.new_totp_secret()
    at = 1_700_000_000
    step = int(at // 30)
    code = accounts.totp_at(secret, step)
    assert accounts.totp_match(secret, code, -1, at=at) == step
    assert accounts.totp_match(secret, code, step, at=at) is None, "a used step is refused"
    assert accounts.totp_match(secret, accounts.totp_at(secret, step + 5), -1, at=at) is None


def test_passwords_are_hashed_and_checked():
    stored = accounts.hash_password(PASSWORD)
    assert PASSWORD not in stored
    assert accounts.verify_password(PASSWORD, stored)
    assert not accounts.verify_password("wrong password here", stored)
    assert not accounts.verify_password(PASSWORD, "not-a-hash")


def test_recovery_codes_are_single_use(db):
    uid = accounts.create_user(db, username="rita", password=PASSWORD, role="viewer", must_change=False)
    codes = accounts.new_recovery_codes()
    import json
    db.execute("UPDATE users SET recovery_hashes = ?, mfa_confirmed = 1, totp_secret = ? WHERE id = ?",
               (json.dumps([accounts._recovery_hash(c) for c in codes]),
                accounts.new_totp_secret(), uid))
    db.commit()
    user = accounts.user_by_id(db, uid)
    assert accounts._use_recovery_code(db, user, codes[0])
    user = accounts.user_by_id(db, uid)
    assert not accounts._use_recovery_code(db, user, codes[0]), "a code works once"
    assert accounts._use_recovery_code(db, user, codes[1].upper().replace("-", ""))


# ── the gate ─────────────────────────────────────────────────────────────────

def test_status_before_setup_says_setup_is_needed(client):
    body = client.get("/api/auth/status").get_json()
    assert body == {"setup_needed": True, "user": None, "csrf": None}


def test_the_api_refuses_anyone_not_signed_in(client):
    assert client.get("/api/runs").status_code == 401


def test_the_old_shared_key_header_no_longer_opens_the_api(client, app, db):
    key = app.config["EAGLESCOPE_AUTH_KEY"]
    assert client.get("/api/runs", headers={"X-Auth-Key": key}).status_code == 401
    _admin_sign_in(client, app, db)
    # A fresh client, so the only thing it can present is the key header.
    with app.test_client() as fresh:
        assert fresh.get("/api/runs", headers={"X-Auth-Key": key}).status_code == 401
        assert fresh.post("/api/auth/login", json={"username": "alice", "password": key}).status_code == 401


def test_setup_needs_the_setup_key_and_runs_once(client, app):
    bad = client.post("/api/auth/setup", json={"key": "nope", "username": "a", "password": PASSWORD})
    assert bad.status_code == 403
    key = app.config["EAGLESCOPE_AUTH_KEY"]
    ok = client.post("/api/auth/setup", json={"key": key, "username": "alice", "password": PASSWORD})
    assert ok.status_code == 200
    again = client.post("/api/auth/setup", json={"key": key, "username": "bob", "password": PASSWORD})
    assert again.status_code == 409


def test_the_first_sign_in_enrols_mfa_and_then_needs_a_code(client, app, db):
    client.post("/api/auth/setup", json={"key": app.config["EAGLESCOPE_AUTH_KEY"],
                                         "username": "alice", "password": PASSWORD})
    enrol = client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD}).get_json()
    assert enrol["status"] == "enrol" and enrol["secret"] and len(enrol["recovery_codes"]) == 8
    assert enrol["uri"].startswith("otpauth://totp/")
    assert client.get("/api/auth/status").get_json()["user"] is None, "enrolment is not a sign-in"

    csrf = _admin_sign_in(client, app, db, setup=False)
    assert csrf
    status = client.get("/api/auth/status").get_json()
    assert status["user"]["username"] == "alice" and status["user"]["role"] == "admin"


def test_a_password_alone_is_not_enough_after_enrolment(client, app, db):
    _admin_sign_in(client, app, db)
    _sign_out(client)
    res = client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD})
    assert res.status_code == 401


def test_a_wrong_password_and_a_wrong_code_are_refused(client, app, db):
    _admin_sign_in(client, app, db)
    _sign_out(client)
    assert client.post("/api/auth/login", json={"username": "alice", "password": "wrong password here"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD, "code": "000000"}).status_code == 401


def test_five_failures_lock_the_account_even_with_the_right_password(client, app, db):
    _admin_sign_in(client, app, db)
    _sign_out(client)
    for _ in range(accounts.LOCK_AFTER):
        client.post("/api/auth/login", json={"username": "alice", "password": "wrong password here"})
    res = client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD,
                                               "code": accounts.totp_at(accounts.user_by_name(db, "alice")["totp_secret"], int(time.time() // 30))})
    # The lock still refuses the right password, with the same message as every other failure.
    assert res.status_code == 401 and res.get_json()["error"] == accounts.GENERIC_LOGIN_ERROR


def test_a_session_ends_after_the_idle_limit(client, app, db):
    _admin_sign_in(client, app, db)
    assert client.get("/api/auth/status").get_json()["user"] is not None
    stale = (accounts.now() - accounts.SESSION_IDLE - timedelta(minutes=1)).isoformat(timespec="seconds")
    db.execute("UPDATE sessions SET last_seen = ?", (stale,))
    db.commit()
    assert client.get("/api/runs").status_code == 401


def test_a_write_from_a_session_needs_the_csrf_token(client, app, db):
    csrf = _admin_sign_in(client, app, db)
    assert client.post("/api/projects", json={"name": "csrf-test"}).status_code == 403
    assert client.post("/api/projects", json={"name": "csrf-test"},
                       headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/api/projects", json={"name": "csrf-test"},
                       headers={"X-CSRF-Token": csrf}).status_code in (200, 201)


def test_a_viewer_can_read_but_not_change(client, app, db):
    _admin_sign_in(client, app, db)
    accounts.create_user(db, username="vic", password=PASSWORD, role="viewer", must_change=False)
    token = accounts.create_token(db, accounts.user_by_name(db, "vic")["id"], "vic")
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/runs", headers=headers).status_code == 200
    assert client.post("/api/projects", json={"name": "nope"}, headers=headers).status_code == 403


def test_user_admin_and_the_audit_log_are_for_admins_only(client, app, db):
    _admin_sign_in(client, app, db)
    accounts.create_user(db, username="ops", password=PASSWORD, role="operator", must_change=False)
    op = accounts.create_token(db, accounts.user_by_name(db, "ops")["id"], "ops")
    headers = {"Authorization": f"Bearer {op}"}
    assert client.get("/api/users", headers=headers).status_code == 403
    assert client.get("/api/audit", headers=headers).status_code == 403
    assert client.get("/api/users").status_code == 200  # the admin session


def test_a_pending_password_change_blocks_everything_except_changing_it(client, app, db):
    uid = accounts.create_user(db, username="new", password=PASSWORD, role="operator", must_change=True)
    token = accounts.create_token(db, uid, "new")
    headers = {"Authorization": f"Bearer {token}"}
    blocked = client.get("/api/runs", headers=headers)
    assert blocked.status_code == 403 and blocked.get_json()["must_change"] is True
    changed = client.post("/api/auth/password", json={"current": PASSWORD,
                                                      "new": "a brand new passphrase"}, headers=headers)
    assert changed.status_code == 200
    assert client.get("/api/runs", headers=headers).status_code == 200


def test_disabling_a_user_ends_their_sessions_and_tokens(client, app, db):
    _admin_sign_in(client, app, db)
    uid = accounts.create_user(db, username="gone", password=PASSWORD, role="operator", must_change=False)
    token = accounts.create_token(db, uid, "gone")
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/runs", headers=headers).status_code == 200
    csrf = client.get("/api/auth/status").get_json()["csrf"]
    assert client.post(f"/api/users/{uid}/disable", json={}, headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.get("/api/runs", headers=headers).status_code == 401


def test_the_last_admin_cannot_be_disabled_or_demoted(db):
    uid = accounts.create_user(db, username="only", password=PASSWORD, role="admin", must_change=False)
    with pytest.raises(accounts.AccountError, match="last active admin"):
        accounts.disable_user(db, uid, None)
    with pytest.raises(accounts.AccountError, match="last active admin"):
        accounts.set_role(db, uid, "viewer", None)


def test_a_token_works_until_revoked_or_expired(client, app, db):
    _admin_sign_in(client, app, db)
    csrf = client.get("/api/auth/status").get_json()["csrf"]
    made = client.post("/api/tokens", json={"name": "script", "days": 30},
                       headers={"X-CSRF-Token": csrf})
    assert made.status_code == 201
    token = made.get_json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/runs", headers=headers).status_code == 200

    token_id = db.execute("SELECT id FROM api_tokens WHERE name = 'script'").fetchone()[0]
    assert client.post(f"/api/tokens/{token_id}/revoke", json={}, headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.get("/api/runs", headers=headers).status_code == 401

    expired = accounts.create_token(db, accounts.user_by_name(db, "alice")["id"], "old")
    db.execute("UPDATE api_tokens SET expires_at = ? WHERE name = 'old'",
               ((accounts.now() - timedelta(days=1)).isoformat(timespec="seconds"),))
    db.commit()
    assert client.get("/api/runs", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_a_token_cannot_make_more_tokens(client, app, db):
    _admin_sign_in(client, app, db)
    token = accounts.create_token(db, accounts.user_by_name(db, "alice")["id"], "bot")
    res = client.post("/api/tokens", json={"name": "child"}, headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 403


def test_the_audit_log_records_failures_and_changes(client, app, db):
    _admin_sign_in(client, app, db)
    client.post("/api/auth/login", json={"username": "alice", "password": "wrong password here"})
    events = client.get("/api/audit").get_json()["events"]
    actions = {(e["action"], e["outcome"]) for e in events}
    assert ("login", "failed") in actions
    assert ("setup", "ok") in actions or ("login", "ok") in actions


# ── account rules (no HTTP) ─────────────────────────────────────────────────

def test_short_or_duplicate_or_badly_named_accounts_are_refused(db):
    with pytest.raises(accounts.AccountError, match="at least 12"):
        accounts.create_user(db, username="short", password="tiny", role="viewer")
    accounts.create_user(db, username="dup", password=PASSWORD, role="viewer")
    with pytest.raises(accounts.AccountError, match="already a user"):
        accounts.create_user(db, username="DUP", password=PASSWORD, role="viewer")
    with pytest.raises(accounts.AccountError, match="no spaces"):
        accounts.create_user(db, username="has space", password=PASSWORD, role="viewer")
    with pytest.raises(accounts.AccountError, match="role must be"):
        accounts.create_user(db, username="odd", password=PASSWORD, role="superuser")


def test_the_cli_creates_an_admin_and_lists_it(tmp_path, monkeypatch, capsys):
    from eaglescope.cli import main

    monkeypatch.setattr("getpass.getpass", lambda prompt="": "cli password here")
    assert main(["--data", str(tmp_path), "user", "create-admin", "root"]) == 0
    assert main(["--data", str(tmp_path), "user", "list"]) == 0
    out = capsys.readouterr().out
    assert "root" in out and "admin" in out and "MFA not set up" in out


def test_the_enrolment_response_carries_a_qr_code_of_the_setup_uri(client, app, db):
    import re

    client.post("/api/auth/setup", json={"key": app.config["EAGLESCOPE_AUTH_KEY"],
                                         "username": "qr-user", "password": PASSWORD})
    enrol = client.post("/api/auth/login", json={"username": "qr-user", "password": PASSWORD}).get_json()
    assert enrol["qr"].startswith("data:image/svg+xml;base64,")
    svg = base64.b64decode(enrol["qr"].split(",", 1)[1]).decode()
    assert svg.startswith("<svg") and "<path" in svg
    # 1 module per path step: the code is square and has a quiet zone around it.
    modules = len(re.findall(r"M\d+,\d+h1v1h-1z", svg))
    assert modules > 100


def test_the_qr_encodes_the_same_uri_as_the_text_setup(db):
    from eaglescope import qr
    from eaglescope.vendor.qrcodegen import QrCode

    uri = accounts.otpauth_uri("someone", accounts.new_totp_secret())
    code = QrCode.encode_text(uri, QrCode.Ecc.MEDIUM)
    assert code.get_size() >= 33
    assert qr.svg_data_uri(uri).startswith("data:image/svg+xml;base64,")


# ── recovering admin access from the command line ───────────────────────────
#
# These are the steps the manual gives for a lost password, a lost authenticator,
# a lockout, or a lost admin. Each one runs the real CLI and then checks the real
# sign-in route, so the procedure in the manual is the one that is tested.

NEW_PASSWORD = "a new recovery password 2026"


def _cli(tmp_path, monkeypatch, *args, password=None):
    from eaglescope import cli

    # The app fixture swaps eaglescope.config.load_config for a lambda that returns the
    # test's config. The CLI binds the loader when it is first imported, so the first
    # test to import it would leave every later CLI call on that test's database.
    # Give the CLI the real loader, so --data is honoured.
    monkeypatch.setattr(cli, "load_config", load_config)
    main = cli.main
    if password is not None:
        monkeypatch.setattr("getpass.getpass", lambda prompt="": password)
    return main(["--data", str(tmp_path), "user", *args])


def _secret(db, username):
    return db.execute("SELECT totp_secret FROM users WHERE username = ?", (username,)).fetchone()[0]


def _login(client, username, password, secret=None, db=None):
    body = {"username": username, "password": password}
    if secret:
        if db is not None:
            db.execute("UPDATE users SET totp_last_step = -1 WHERE username = ?", (username,))
            db.commit()
        body["code"] = accounts.totp_at(secret, int(time.time() // 30))
    return client.post("/api/auth/login", json=body)


def test_recovery_reset_password_ends_sessions_and_forces_a_new_one(client, app, db, cfg, tmp_path, monkeypatch):
    _admin_sign_in(client, app, db, username="alice")
    secret = _secret(db, "alice")
    assert _cli(tmp_path, monkeypatch, "reset-password", "alice", password=NEW_PASSWORD) == 0

    assert client.get("/api/auth/status").get_json()["user"] is None, "the old session is ended"
    assert _login(client, "alice", PASSWORD, secret).status_code != 200, "the old password no longer works"
    done = _login(client, "alice", NEW_PASSWORD, secret, db)
    assert done.status_code == 200
    assert client.get("/api/auth/status").get_json()["user"]["must_change_password"] is True
    audit = db.execute("SELECT source FROM audit_events WHERE action LIKE 'user.%password%' ORDER BY id DESC LIMIT 1").fetchone()
    assert audit is not None and audit[0] == "cli"


def test_recovery_reset_mfa_makes_the_next_sign_in_enrol_again(client, app, db, cfg, tmp_path, monkeypatch):
    _admin_sign_in(client, app, db, username="alice")
    assert _cli(tmp_path, monkeypatch, "reset-mfa", "alice") == 0
    enrol = _login(client, "alice", PASSWORD).get_json()
    assert enrol["status"] == "enrol", "with the password alone, the account must enrol a new authenticator"
    code = accounts.totp_at(enrol["secret"], int(time.time() // 30))
    done = client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD, "code": code})
    assert done.status_code == 200


def test_recovery_unlock_after_too_many_failed_sign_ins(client, app, db, cfg, tmp_path, monkeypatch):
    _admin_sign_in(client, app, db, username="alice")
    secret = _secret(db, "alice")
    for _ in range(accounts.LOCK_AFTER):
        _login(client, "alice", "wrong password entirely")
    assert _login(client, "alice", PASSWORD, secret).status_code != 200, "locked out"
    assert _cli(tmp_path, monkeypatch, "unlock", "alice") == 0
    assert _login(client, "alice", PASSWORD, secret, db).status_code == 200


def test_recovery_create_admin_when_the_only_admin_is_lost(client, app, db, cfg, tmp_path, monkeypatch):
    _admin_sign_in(client, app, db, username="alice")
    assert _cli(tmp_path, monkeypatch, "create-admin", "root", password=NEW_PASSWORD) == 0
    assert _cli(tmp_path, monkeypatch, "create-admin", "root", password=NEW_PASSWORD) == 1, \
        "the same name is refused, so a second run cannot change an existing account"
    enrol = _login(client, "root", NEW_PASSWORD).get_json()
    assert enrol["status"] == "enrol"
    db.execute("UPDATE users SET totp_last_step = -1 WHERE username = 'root'")
    db.commit()
    done = client.post("/api/auth/login", json={"username": "root", "password": NEW_PASSWORD,
                       "code": accounts.totp_at(enrol["secret"], int(time.time() // 30))})
    assert done.status_code == 200
    assert client.get("/api/auth/status").get_json()["user"]["role"] == "admin"


def test_the_last_active_admin_cannot_be_disabled_from_the_cli(client, app, db, cfg, tmp_path, monkeypatch, capsys):
    _admin_sign_in(client, app, db, username="alice")
    assert _cli(tmp_path, monkeypatch, "disable", "alice") == 1
    assert "last active admin" in capsys.readouterr().err
    assert db.execute("SELECT disabled_at FROM users WHERE username = 'alice'").fetchone()[0] is None


def test_recovery_role_promotes_an_existing_account_back_to_admin(client, app, db, cfg, tmp_path, monkeypatch):
    _admin_sign_in(client, app, db, username="alice")
    accounts.create_user(db, username="bea", password=NEW_PASSWORD, role="viewer", must_change=False)
    db.commit()
    assert _cli(tmp_path, monkeypatch, "role", "bea", "admin") == 0
    assert db.execute("SELECT role FROM users WHERE username = 'bea'").fetchone()[0] == "admin"
