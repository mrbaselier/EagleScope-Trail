"""JSON API for the SPA."""

from __future__ import annotations

import hmac
import json
import math
import re
import shutil
import tempfile
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, g, jsonify, request, send_file

from eaglescope import accounts, qr
from eaglescope.analytics import scan_quality
from eaglescope.api._db import get_catalog, get_config, get_db, resolve_run
from eaglescope.ingest import pipeline, quality
from eaglescope.query import facets
from eaglescope.query.filters import FilterError
from eaglescope.scan import executor

api = Blueprint("api", __name__, url_prefix="/api")

# Upload jobs. A lock-guarded dict is enough — ingest takes seconds and the app
# binds to localhost, so there is no need for a real queue.
_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()


def _row_to_dict(row) -> dict:
    out = dict(row)
    for key in ("summary_json", "warnings_json"):
        if key in out and out[key]:
            try:
                out[key.removesuffix("_json")] = json.loads(out[key])
            except json.JSONDecodeError:
                pass
            out.pop(key, None)
    return out


@api.errorhandler(FilterError)
def _bad_filter(exc: FilterError):
    return jsonify({"error": str(exc)}), 400


_MAX_INT = 2 ** 63 - 1


def _whole(value, name: str, default: int, lo: int = 1, hi: int = 10 ** 9) -> int:
    """A whole-number parameter from the URL or a body. Anything else is a 400, never a 500:
    text, decimals, exponents, booleans, and numbers outside lo..hi."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise FilterError(f"{name} must be a whole number")
    try:
        number = int(str(value).strip())
    except ValueError:
        raise FilterError(f"{name} must be a whole number")
    if number < lo or number > min(hi, _MAX_INT):
        raise FilterError(f"{name} must be between {lo} and {min(hi, _MAX_INT)}")
    return number


def _check_filter_value(value, path: str = "filters") -> None:
    """Filters are a JSON object of plain values. Reject anything else before it reaches the SQL
    builder, including numbers that overflow to infinity (1e400) and NaN."""
    if isinstance(value, dict):
        for key, inner in value.items():
            _check_filter_value(inner, f"{path}.{key}")
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            _check_filter_value(inner, f"{path}[{index}]")
    elif isinstance(value, float) and not math.isfinite(value):
        raise FilterError(f"{path} must be a finite number")


# ── Accounts, sessions and tokens ────────────────────────────────────────────
#
# Sign-in needs a password and a TOTP code (or a one-time recovery code). The
# app-wide key only creates the first admin account, through /auth/setup, and
# is refused everywhere else. See eaglescope/accounts.py.

SESSION_MAX_AGE = 12 * 60 * 60


def _actor() -> dict:
    return g.principal


def _account_error(exc: accounts.AccountError):
    return jsonify({"error": str(exc)}), 400


def _user_json(row) -> dict:
    return {
        "id": row["id"], "username": row["username"], "display_name": row["display_name"],
        "role": row["role"], "mfa_confirmed": bool(row["mfa_confirmed"]),
        "must_change_password": bool(row["must_change_password"]),
        "disabled": bool(row["disabled_at"]), "locked_until": row["locked_until"],
        "last_login_at": row["last_login_at"], "created_at": row["created_at"],
    }


def _token_json(row) -> dict:
    return {"id": row["id"], "name": row["name"], "username": row["username"], "scope": row["scope"],
            "created_at": row["created_at"], "expires_at": row["expires_at"],
            "last_used_at": row["last_used_at"], "revoked": bool(row["revoked_at"])}


@api.get("/auth/status")
def auth_status():
    conn = get_db()
    principal = accounts.request_principal(conn, request.headers, request.cookies)
    if principal is None or principal["kind"] != "session":
        return jsonify({"setup_needed": accounts.user_count(conn) == 0, "user": None, "csrf": None})
    return jsonify({
        "setup_needed": False,
        "user": {"id": principal["user_id"], "username": principal["username"],
                 "role": principal["role"], "must_change_password": principal["must_change"]},
        "csrf": principal["csrf"],
    })


@api.post("/auth/setup")
def auth_setup():
    """Create the first admin account. Works once, and only with the setup key."""
    conn = get_db()
    body = request.get_json(silent=True) or {}
    if accounts.user_count(conn) > 0:
        return jsonify({"error": "setup is already done; sign in instead"}), 409
    key = str(body.get("key", ""))
    if not hmac.compare_digest(key, current_app.config["EAGLESCOPE_AUTH_KEY"]):
        accounts.audit(conn, "setup", "denied", detail="wrong setup key", source="web")
        return jsonify({"error": "that is not the setup key"}), 403
    try:
        accounts.create_user(conn, username=str(body.get("username", "")),
                             password=str(body.get("password", "")), role="admin",
                             must_change=False)
    except accounts.AccountError as exc:
        return _account_error(exc)
    accounts.audit(conn, "setup", "ok", username=str(body.get("username", "")), source="web")
    return jsonify({"ok": True})


# Failed sign-ins per client address, so one machine cannot try many passwords or lock many accounts.
# Kept in memory: it resets when the container restarts, which is acceptable for this limit.
_LOGIN_WINDOW_S = 15 * 60
_LOGIN_MAX_FAILURES_PER_ADDRESS = 30
_login_failures: dict[str, list[float]] = {}
_login_failures_lock = threading.Lock()


def _login_throttled(address: str) -> bool:
    cutoff = time.monotonic() - _LOGIN_WINDOW_S
    with _login_failures_lock:
        recent = [t for t in _login_failures.get(address, []) if t > cutoff]
        _login_failures[address] = recent
        return len(recent) >= _LOGIN_MAX_FAILURES_PER_ADDRESS


def _login_failed(address: str) -> None:
    with _login_failures_lock:
        _login_failures.setdefault(address, []).append(time.monotonic())


@api.post("/auth/login")
def auth_login():
    conn = get_db()
    address = request.remote_addr or "unknown"
    if _login_throttled(address):
        return jsonify({"error": accounts.GENERIC_LOGIN_ERROR}), 429
    body = request.get_json(silent=True) or {}
    try:
        result = accounts.login(conn, str(body.get("username", "")), str(body.get("password", "")),
                                str(body.get("code", "")), source="web")
    except accounts.LoginError as exc:
        _login_failed(address)
        return jsonify({"error": str(exc)}), 401
    if result["status"] == "enrol":
        return jsonify({"status": "enrol", "secret": result["secret"], "uri": result["uri"],
                        "qr": qr.svg_data_uri(result["uri"]),
                        "recovery_codes": result["recovery_codes"]})
    token, csrf = accounts.create_session(conn, result["user_id"])
    user = accounts.user_by_id(conn, result["user_id"])
    resp = jsonify({"status": "ok", "csrf": csrf,
                    "user": {"id": user["id"], "username": user["username"], "role": user["role"],
                             "must_change_password": bool(user["must_change_password"])}})
    resp.set_cookie(accounts.SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, httponly=True,
                    samesite="Strict", secure=request.is_secure, path="/")
    return resp


@api.post("/auth/logout")
def auth_logout():
    principal = _actor()
    if principal["kind"] == "session":
        cookie = request.cookies.get(accounts.SESSION_COOKIE, "")
        accounts.end_session(get_db(), cookie)
    accounts.audit(get_db(), "logout", "ok", username=principal["username"], source="web")
    resp = jsonify({"ok": True})
    resp.delete_cookie(accounts.SESSION_COOKIE, path="/", samesite="Strict")
    return resp


@api.post("/auth/password")
def auth_password():
    principal = _actor()
    body = request.get_json(silent=True) or {}
    try:
        accounts.change_password(get_db(), principal["user_id"], str(body.get("current", "")),
                                 str(body.get("new", "")), keep_token_hash=principal.get("token_hash"))
    except accounts.AccountError as exc:
        accounts.audit(get_db(), "password.change", "failed", username=principal["username"])
        return _account_error(exc)
    accounts.audit(get_db(), "password.change", "ok", username=principal["username"])
    return jsonify({"ok": True})


@api.get("/users")
def users_list():
    rows = get_db().execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
    return jsonify({"users": [_user_json(r) for r in rows]})


@api.post("/users")
def users_create():
    body = request.get_json(silent=True) or {}
    conn = get_db()
    try:
        user_id = accounts.create_user(conn, username=str(body.get("username", "")),
                                       password=str(body.get("password", "")),
                                       role=str(body.get("role", "viewer")),
                                       display_name=str(body.get("display_name", "")),
                                       must_change=True)
    except accounts.AccountError as exc:
        return _account_error(exc)
    accounts.audit(conn, "user.create", "ok", username=_actor()["username"],
                   object=str(body.get("username", "")), detail=str(body.get("role", "")))
    return jsonify({"id": user_id}), 201


def _admin_action(action: str, fn, *args) -> Any:
    """Run one user-admin change, audit it, and turn refusals into 400s."""
    conn = get_db()
    principal = _actor()
    user_id = int(args[0])
    target = accounts.user_by_id(conn, user_id)
    name = target["username"] if target else str(user_id)
    try:
        fn(conn, *args)
    except accounts.AccountError as exc:
        accounts.audit(conn, action, "failed", username=principal["username"], object=name,
                       detail=str(exc))
        return _account_error(exc)
    accounts.audit(conn, action, "ok", username=principal["username"], object=name)
    return jsonify({"ok": True})


@api.post("/users/<int:user_id>/role")
def users_role(user_id: int):
    role = str((request.get_json(silent=True) or {}).get("role", ""))
    actor = _actor()["user_id"]
    return _admin_action("user.role", lambda c, uid, r: accounts.set_role(c, uid, r, actor),
                         user_id, role)


@api.post("/users/<int:user_id>/disable")
def users_disable(user_id: int):
    actor = _actor()["user_id"]
    return _admin_action("user.disable", lambda c, uid: accounts.disable_user(c, uid, actor), user_id)


@api.post("/users/<int:user_id>/enable")
def users_enable(user_id: int):
    return _admin_action("user.enable", accounts.enable_user, user_id)


@api.post("/users/<int:user_id>/reset-mfa")
def users_reset_mfa(user_id: int):
    return _admin_action("user.reset_mfa", accounts.reset_mfa, user_id)


@api.post("/users/<int:user_id>/reset-password")
def users_reset_password(user_id: int):
    password = str((request.get_json(silent=True) or {}).get("password", ""))
    return _admin_action("user.reset_password",
                         lambda c, uid: accounts.reset_password(c, uid, password), user_id)


@api.get("/tokens")
def tokens_list():
    principal = _actor()
    everyone = request.args.get("all") == "1" and principal["role"] == "admin"
    rows = accounts.list_tokens(get_db(), None if everyone else principal["user_id"])
    return jsonify({"tokens": [_token_json(r) for r in rows]})


@api.post("/tokens")
def tokens_create():
    principal = _actor()
    if principal["kind"] != "session":
        return jsonify({"error": "create tokens from the web sign-in, not with a token"}), 403
    body = request.get_json(silent=True) or {}
    conn = get_db()
    try:
        days = int(body.get("days", accounts.TOKEN_DEFAULT_DAYS))
    except (TypeError, ValueError):
        return jsonify({"error": "days must be a whole number"}), 400
    scope = str(body.get("scope", "full"))
    try:
        token = accounts.create_token(conn, principal["user_id"], str(body.get("name", "")), days, scope)
    except accounts.AccountError as exc:
        return _account_error(exc)
    accounts.audit(conn, "token.create", "ok", username=principal["username"],
                   object=str(body.get("name", "")), detail=f"scope {scope}")
    # Shown once. Only its hash is kept.
    return jsonify({"token": token}), 201


@api.post("/tokens/<int:token_id>/revoke")
def tokens_revoke(token_id: int):
    principal = _actor()
    conn = get_db()
    try:
        accounts.revoke_token(conn, token_id, principal["user_id"], principal["role"] == "admin")
    except accounts.AccountError as exc:
        return _account_error(exc)
    accounts.audit(conn, "token.revoke", "ok", username=principal["username"], object=str(token_id))
    return jsonify({"ok": True})


@api.get("/audit")
def audit_list():
    rows = accounts.list_audit(get_db(), min(_whole(request.args.get("limit"), "limit", 200), 1000))
    return jsonify({"events": [dict(r) for r in rows]})


# ── Meta ────────────────────────────────────────────────────────────────────

@api.get("/columns")
def columns():
    catalog = get_catalog()
    payload = catalog.as_dict()

    run = resolve_run(get_db(), request.args.get("run"), request.args.get("project"))
    if run:
        fill = facets.visible_columns(get_db(), run["id"])
        payload["source_fill"] = fill
        # Auto-hide any column whose underlying httpx field was entirely empty
        # for this run. That makes today's empty columns a non-issue and makes
        # them appear automatically when richer flags are used.
        payload["empty_source_columns"] = sorted(
            name for name, pct in fill.items() if pct == 0.0
        )
    return jsonify(payload)


@api.get("/projects")
def projects():
    from eaglescope.ingest.store import list_projects
    return jsonify({"projects": [dict(r) for r in list_projects(get_db())]})


_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,48}[a-z0-9]$")


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "").strip().lower()).strip("-")
    return slug[:50].strip("-")


@api.post("/projects")
def create_project():
    """Create a project from the UI.

    The slug is derived from the name unless one is given, because a user typing
    "Acme Corp" should not have to know that the CLI wants `acme-corp`.
    """
    payload = request.get_json(silent=True) or {}
    name = str(payload.get("name") or "").strip()
    slug = str(payload.get("slug") or "").strip().lower() or _slugify(name)
    if not name:
        return jsonify({"error": "a project name is required"}), 400
    if not _SLUG.match(slug):
        return jsonify({"error": f"{slug!r} is not a usable short name — use "
                                 f"letters, numbers, and hyphens"}), 400

    conn = get_db()
    existing = conn.execute("SELECT slug, name FROM projects WHERE slug = ?",
                            (slug,)).fetchone()
    if existing:
        return jsonify({"error": f"a project with the short name {slug!r} "
                                 f"already exists ({existing['name']})"}), 409

    from eaglescope.ingest.store import upsert_project
    project_id = upsert_project(conn, slug, name)
    conn.commit()
    return jsonify({"id": project_id, "slug": slug, "name": name,
                    "run_count": 0}), 201


@api.get("/projects/<slug>/stats")
def project_stats_route(slug: str):
    """What a project holds. The UI shows this before asking to confirm a delete."""
    from eaglescope.ingest.store import project_stats

    conn = get_db()
    row = conn.execute("SELECT id, slug, name FROM projects WHERE slug = ?",
                       (slug,)).fetchone()
    if not row:
        return jsonify({"error": f"no project named {slug!r}"}), 404
    return jsonify({"project": dict(row), "stats": project_stats(conn, row["id"])})


@api.delete("/projects/<slug>")
def delete_project_route(slug: str):
    """Delete a project and all of its scans.

    The confirmation is checked here, not only in the browser. A client-side
    `confirm()` is a courtesy; the server is what actually stands between a
    mis-typed URL and an irreversible delete.
    """
    from eaglescope.ingest.store import delete_project

    payload = request.get_json(silent=True) or {}
    conn = get_db()
    row = conn.execute("SELECT id, slug, name FROM projects WHERE slug = ?",
                       (slug,)).fetchone()
    if not row:
        return jsonify({"error": f"no project named {slug!r}"}), 404
    if str(payload.get("confirm") or "") != slug:
        return jsonify({"error": f"to delete this project, send confirm={slug!r}"
                        }), 400

    config = get_config()
    stats = delete_project(conn, row["id"], raw_dir=config.raw_dir,
                           evidence_dir=config.evidence_dir)
    return jsonify({"deleted": dict(row), "removed": stats})


def _set_run_archived(run_id: int, archived: bool):
    conn = get_db()
    row = conn.execute("SELECT r.id, r.run_key, p.slug AS project_slug FROM runs r"
                       " JOIN projects p ON p.id = r.project_id WHERE r.id = ?", (run_id,)).fetchone()
    if row is None:
        return jsonify({"error": "no such run"}), 404
    principal = _actor()
    conn.execute("UPDATE runs SET archived_at = ? WHERE id = ?",
                 (datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if archived else None, run_id))
    conn.commit()
    accounts.audit(conn, "run.archive" if archived else "run.unarchive", "ok",
                   username=principal["username"], object=row["run_key"], source="api")
    return jsonify({"id": run_id, "archived": archived})


@api.post("/runs/<int:run_id>/archive")
def run_archive(run_id: int):
    """Hide a run from lists and from "latest". Its results and exports are kept."""
    return _set_run_archived(run_id, True)


@api.post("/runs/<int:run_id>/unarchive")
def run_unarchive(run_id: int):
    return _set_run_archived(run_id, False)


@api.delete("/runs/<int:run_id>")
def delete_run_route(run_id: int):
    """Delete one run.

    Later runs keep their stored diffs, which were computed against this one. That
    is deliberate — recomputing them would silently rewrite history the user has
    already read. `eaglescope reindex` rebuilds them on request.
    """
    from eaglescope.ingest.store import delete_run

    payload = request.get_json(silent=True) or {}
    conn = get_db()
    row = conn.execute(
        "SELECT r.id, r.run_key, r.label, p.slug AS project_slug "
        "FROM runs r JOIN projects p ON p.id = r.project_id WHERE r.id = ?",
        (run_id,)).fetchone()
    if not row:
        return jsonify({"error": f"no run with id {run_id}"}), 404
    if str(payload.get("confirm") or "") != row["run_key"]:
        return jsonify({"error": "to delete this run, send confirm with its "
                                 "run key"}), 400

    archive = get_config().raw_dir / f"{row['run_key']}.csv.gz"
    archive.unlink(missing_ok=True)
    shutil.rmtree(get_config().evidence_dir / row["run_key"], ignore_errors=True)
    delete_run(conn, run_id)
    conn.commit()
    return jsonify({"deleted": dict(row),
                    "note": "stored diffs on later runs were left as they were — "
                            "run `eaglescope reindex` to rebuild them"})


RESET_PHRASE = "DELETE EVERYTHING"


@api.post("/reset")
def reset_route():
    """Empty the whole store.

    Requires a typed phrase rather than a boolean. A stray `{"confirm": true}`
    from a copied snippet should not be able to wipe an estate's scan history.
    """
    from eaglescope.ingest.store import reset_all

    payload = request.get_json(silent=True) or {}
    if str(payload.get("confirm") or "") != RESET_PHRASE:
        return jsonify({"error": f"to empty the store, send "
                                 f"confirm={RESET_PHRASE!r}"}), 400
    config = get_config()
    counts = reset_all(get_db(), raw_dir=config.raw_dir, evidence_dir=config.evidence_dir)
    return jsonify({"reset": True, "removed": counts})


@api.get("/runs")
def runs():
    conn = get_db()
    project = request.args.get("project")
    sql = (
        "SELECT r.*, p.slug AS project_slug, p.name AS project_name "
        "FROM runs r JOIN projects p ON p.id = r.project_id"
    )
    params: list = []
    clauses = []
    if project:
        clauses.append("p.slug = ?")
        params.append(project)
    # Archived runs are hidden unless asked for. They are kept either way.
    if request.args.get("archived") not in ("1", "only"):
        clauses.append("r.archived_at IS NULL")
    elif request.args.get("archived") == "only":
        clauses.append("r.archived_at IS NOT NULL")
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY COALESCE(r.started_at,'') DESC, r.id DESC"
    return jsonify({"runs": [_row_to_dict(r) for r in conn.execute(sql, params)]})



# ── Scanning ────────────────────────────────────────────────────────────────
#
# The only endpoints that cause traffic to leave this machine. Everything else
# analyses a file. Scans run in a background thread and are tracked in memory —
# a server restart loses an in-flight scan, and the UI says so rather than
# leaving a progress bar stuck forever.

_SCANS: dict[str, dict[str, Any]] = {}
_SCANS_LOCK = threading.Lock()
# Shared with the scheduler (v2, scan/scheduler.py) — a scheduled run and a
# manual one must never execute at the same time, so both acquire the same
# semaphore rather than two separate ones. Imported, not redefined here.
_SCAN_SLOT = executor.SCAN_SLOT


@api.get("/scan/tools")
def scan_tools():
    """Whether the scanners are present, and how to get them if not.

    `ready` reflects CORE tools only (subfinder/httpx) — dnsx/mapcidr/tlsx
    power DNS/network analysis and TLS certificate reading, both of which
    run unconditionally now but degrade gracefully (a skip_reason on their
    own sidecar collector) if absent, so a machine missing them can still
    run a plain scan. Requiring all five here would make `ready` false on
    any install that never set those up, which is not what it means.
    """
    from eaglescope.scan import catalogue, inventory
    from eaglescope.scan import tools as scan_tools_mod

    found = inventory()
    return jsonify({
        "tools": {name: tool.as_dict() for name, tool in found.items()},
        "ready": all(found[name].available for name in scan_tools_mod.CORE),
        "options": catalogue(),
    })


@api.post("/scan/preview")
def scan_preview():
    """What a scan would do, with no network traffic. The form shows it before Start."""
    from eaglescope.scan import OptionError, plan

    payload = request.get_json(silent=True) or {}
    wordlist_path, refusal = _resolved_wordlist(payload)
    if refusal:
        return refusal
    try:
        return jsonify(plan.build(payload, wordlist_path=wordlist_path))
    except OptionError as exc:
        return jsonify({"error": str(exc)}), 400


def _resolved_wordlist(payload: dict):
    """Brute force names a wordlist the operator stored. The server turns that name
    into its own file path, so the browser never supplies a path. Returns
    (path, refusal-response-or-None)."""
    if not payload.get("brute_force"):
        return "", None
    from eaglescope.scan import bruteforce
    try:
        return bruteforce.resolve_wordlist(
            get_config().data_dir, str(payload.get("brute_wordlist") or "")), None
    except bruteforce.WordlistError as exc:
        return "", (jsonify({"error": str(exc)}), 400)


@api.get("/wordlists")
def wordlists_list():
    from eaglescope.scan import bruteforce
    return jsonify({"wordlists": bruteforce.list_wordlists(get_config().data_dir),
                    "max_words": bruteforce.MAX_WORDS,
                    "max_upload_bytes": bruteforce.MAX_UPLOAD_BYTES})


@api.post("/wordlists")
def wordlists_upload():
    """Store a wordlist for brute force. The body is the raw text (one label per
    line); `name` in the query string names the stored file."""
    from eaglescope.scan import bruteforce
    if accounts.ROLE_RANK[_actor()["role"]] < accounts.ROLE_RANK["operator"]:
        return jsonify({"error": "your role cannot add a wordlist"}), 403
    try:
        summary = bruteforce.store_wordlist(
            get_config().data_dir, request.args.get("name") or "", request.get_data())
    except bruteforce.WordlistError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(summary), 201


@api.delete("/wordlists/<name>")
def wordlists_delete(name: str):
    from eaglescope.scan import bruteforce
    if accounts.ROLE_RANK[_actor()["role"]] < accounts.ROLE_RANK["operator"]:
        return jsonify({"error": "your role cannot remove a wordlist"}), 403
    try:
        removed = bruteforce.delete_wordlist(get_config().data_dir, name)
    except bruteforce.WordlistError as exc:
        return jsonify({"error": str(exc)}), 400
    return (jsonify({"deleted": name}) if removed
            else (jsonify({"error": "no such wordlist"}), 404))


@api.post("/scan")
def scan_start():
    from eaglescope.scan import OptionError, parse

    payload = request.get_json(silent=True) or {}
    project = str(payload.get("project") or "").strip()
    if not project:
        return jsonify({"error": "choose a project for the scan first"}), 400

    conn = get_db()
    row = conn.execute("SELECT slug FROM projects WHERE slug = ?",
                       (project,)).fetchone()
    if not row:
        return jsonify({"error": f"no project named {project!r}"}), 404

    wordlist_path, refusal = _resolved_wordlist(payload)
    if refusal:
        return refusal
    try:
        options = parse(payload, wordlist_path=wordlist_path)
    except OptionError as exc:
        return jsonify({"error": str(exc)}), 400

    from eaglescope import edition
    from eaglescope.ingest.normalize import registrable_domain

    ent = edition.entitlements(conn)
    apex = sorted({registrable_domain(d) for d in options.domains})
    if ent.mode == "trial" and (options.ips or options.cidrs):
        return jsonify({"error": "the free trial scans domain names only. IP addresses and ranges need a "
                                 "licence (Settings → Licence)."}), 403
    if ent.domain_cap is not None and len(apex) > ent.domain_cap:
        return jsonify({"error": f"your plan allows {ent.domain_cap} apex domain"
                                 f"{'s' if ent.domain_cap != 1 else ''} to be scanned; this scan names "
                                 f"{len(apex)} ({', '.join(apex[:5])}). Take some out, or upgrade "
                                 "(Settings → Licence)."}), 403

    from eaglescope.scan import disabled as disabled_names

    disabled = disabled_names.load_for_slug(conn, project)
    blocked = [v for v in options.domains + options.ips if disabled_names.is_disabled(v, disabled)]
    if blocked:
        return jsonify({"error": "these are disabled for this project, so no scan goes to them: "
                                 + ", ".join(blocked) + ". Enable them first, or take them out of the targets.",
                        "disabled": blocked}), 400

    with _SCANS_LOCK:
        running = [job for job in _SCANS.values() if job["state"] == "running"]
    if running:
        return jsonify({
            "error": "a scan is already running. Wait for it to finish or cancel "
                     "it — two scans at once would both be rate-limited against "
                     "the same estate.",
            "job_id": running[0]["job_id"],
        }), 409

    job_id = uuid.uuid4().hex[:12]
    label = str(payload.get("label") or "").strip() or None
    cfg = get_config()
    started_at = datetime.now(UTC).replace(microsecond=0).isoformat()

    with _SCANS_LOCK:
        _SCANS[job_id] = {
            "job_id": job_id, "state": "running", "project": project,
            "options": options.as_dict(), "progress": {}, "run": None,
            "error": None,
        }

    def worker() -> None:
        from eaglescope.scan import Cancelled, EmptyResult, ScanError, ScanRun
        from eaglescope.scan.runner import NeedsApproval

        def publish(progress) -> None:
            with _SCANS_LOCK:
                if job_id in _SCANS:
                    _SCANS[job_id]["progress"] = progress.as_dict()

        run = ScanRun(options, on_progress=publish, disabled=disabled)
        with _SCANS_LOCK:
            _SCANS[job_id]["_run"] = run

        acquired = _SCAN_SLOT.acquire(timeout=1)
        if not acquired:
            with _SCANS_LOCK:
                _SCANS[job_id].update(state="error",
                                      error="another scan holds the slot")
            return
        try:
            csv_path = run.run()
            publish(run.progress)

            with _SCANS_LOCK:
                _SCANS[job_id]["state"] = "ingesting"
                _SCANS[job_id]["progress"]["phase"] = "ingesting"
                _SCANS[job_id]["progress"]["message"] = (
                    "Analysing the results and comparing with previous scans")

            result = executor.ingest_scan_result(
                cfg, csv_path, options, run, started_at, project=project,
                label=label)

            with _SCANS_LOCK:
                _SCANS[job_id].update(state="done", run={
                    "run_id": result.run_id, "run_key": result.run_key,
                    "endpoint_count": result.endpoint_count,
                    "host_count": result.host_count,
                    "row_count": result.row_count,
                    "summary": result.summary,
                    "warnings": result.warnings,
                })
        except NeedsApproval as pause:
            # Enumeration is done and cost nobody anything. Probing is the part
            # that sends traffic, so the decision waits here — with the real number
            # in front of the user rather than a guess typed beforehand.
            with _SCANS_LOCK:
                _SCANS[job_id].update(
                    state="awaiting_approval",
                    hosts_found=len(pause.hosts),
                    host_sample=sorted(pause.hosts)[:25],
                    error=None)
        except Cancelled:
            with _SCANS_LOCK:
                _SCANS[job_id].update(state="cancelled",
                                      error="cancelled before it finished")
        except EmptyResult as exc:
            # Not a failure — the target genuinely had nothing to probe or
            # nothing answered. A distinct state so the UI can say so calmly
            # instead of showing the same red "scan failed" a crashed
            # subprocess gets.
            with _SCANS_LOCK:
                _SCANS[job_id].update(state="empty", error=str(exc))
        except (ScanError, pipeline.IncompleteScan, pipeline.DuplicateRun) as exc:
            with _SCANS_LOCK:
                _SCANS[job_id].update(state="error", error=str(exc))
        except Exception as exc:  # surfaced, never swallowed
            with _SCANS_LOCK:
                _SCANS[job_id].update(state="error",
                                      error=f"{type(exc).__name__}: {exc}")
        finally:
            _SCAN_SLOT.release()
            with _SCANS_LOCK:
                _SCANS.get(job_id, {}).pop("_run", None)

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"job_id": job_id, "state": "running"}), 202


@api.get("/scan/<job_id>")
def scan_status(job_id: str):
    with _SCANS_LOCK:
        job = _SCANS.get(job_id)
        if job is None:
            return jsonify({"error": "unknown scan"}), 404
        return jsonify({k: v for k, v in job.items() if not k.startswith("_")})


@api.post("/scan/<job_id>/cancel")
def scan_cancel(job_id: str):
    with _SCANS_LOCK:
        job = _SCANS.get(job_id)
        if job is None:
            return jsonify({"error": "unknown scan"}), 404
        run = job.get("_run")
    if run is None:
        return jsonify({"error": "that scan is not running"}), 409
    run.cancel()
    return jsonify({"cancelling": True})


@api.post("/scan/<job_id>/approve")
def scan_approve(job_id: str):
    """Continue a scan that paused to ask about its size."""
    with _SCANS_LOCK:
        job = _SCANS.get(job_id)
        if job is None:
            return jsonify({"error": "unknown scan"}), 404
        if job["state"] != "awaiting_approval":
            return jsonify({"error": "that scan is not waiting for approval"}), 409
        payload = dict(job["options"])
        hosts = int(job.get("hosts_found") or 0)
        project = job["project"]

    # Re-enumerate rather than trusting a host list round-tripped through the
    # browser: a client-supplied target list would be exactly the injection path
    # the option validator exists to close.
    payload["approved_hosts"] = hosts
    payload["project"] = project
    with _SCANS_LOCK:
        _SCANS[job_id]["state"] = "superseded"

    with current_app.test_request_context(json=payload):
        return scan_start()


@api.get("/scan")
def scan_list():
    """Recent scans, so a reloaded page can find one still in flight."""
    with _SCANS_LOCK:
        jobs = [{k: v for k, v in job.items() if not k.startswith("_")}
                for job in _SCANS.values()]
    return jsonify({"scans": jobs})


# ── Scheduled scanning (v2) ──────────────────────────────────────────────────
#
# A schedule stores the exact same options shape a manual scan builds
# (target_kind/targets/profile/flags/correlate) plus timing and an
# unattended-approval cap — scan/scheduler.py hands it to the identical
# executor.py path a manual scan uses, so a scheduled run and one triggered
# from this API are indistinguishable once ingested.

_PRESETS = ("hourly", "daily", "weekly")














@api.get("/quality")
def data_quality():
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    census = [
        dict(r) for r in conn.execute(
            "SELECT column_name, non_empty, total, fill_pct, sample "
            "FROM run_columns WHERE run_id = ? ORDER BY fill_pct DESC, column_name",
            (run["id"],),
        )
    ]
    inconsistent = conn.execute(
        "SELECT COUNT(*) AS n FROM endpoints "
        "WHERE run_id = ? AND intra_run_inconsistent = 1",
        (run["id"],),
    ).fetchone()["n"]
    collapsed = conn.execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(probe_count - 1), 0) AS extra "
        "FROM endpoints WHERE run_id = ? AND probe_count > 1",
        (run["id"],),
    ).fetchone()

    return jsonify({
        "run": _row_to_dict(run),
        "columns": census,
        "empty_columns": [c["column_name"] for c in census if c["fill_pct"] == 0.0],
        "collapsed_groups": collapsed["n"],
        "collapsed_extra_rows": collapsed["extra"],
        "inconsistent_endpoints": inconsistent,
        "suggestions": quality.suggest_httpx_flags(census),
        "recommended_command": quality.recommended_command(census),
    })


# ── Endpoints grid ──────────────────────────────────────────────────────────

def _query_args() -> dict[str, Any]:
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
    else:
        body = {}
        if request.args.get("filters"):
            try:
                body["filters"] = json.loads(request.args["filters"])
            except (json.JSONDecodeError, RecursionError):
                raise FilterError("filters must be valid JSON")
    if body.get("filters") is not None:
        if not isinstance(body["filters"], dict):
            raise FilterError("filters must be an object of filter names and values")
        _check_filter_value(body["filters"])
    return {
        "filters": body.get("filters") or {},
        "search": body.get("search") or request.args.get("q") or "",
        "sort": body.get("sort") or request.args.get("sort"),
        "page": _whole(body.get("page") or request.args.get("page"), "page", 1),
        "page_size": _whole(body.get("page_size") or request.args.get("page_size"), "page_size", 100, 1, 10000),
        "columns": body.get("columns") or (
            request.args["columns"].split(",") if request.args.get("columns") else None
        ),
        "run": body.get("run") or request.args.get("run"),
        "project": body.get("project") or request.args.get("project"),
        "with_facets": bool(body.get("with_facets", True)),
    }


@api.route("/endpoints/query", methods=["GET", "POST"])
def endpoints_query():
    conn, catalog = get_db(), get_catalog()
    args = _query_args()
    run = resolve_run(conn, args["run"], args["project"])
    if not run:
        return jsonify({"error": "no runs ingested yet", "rows": [], "total": 0}), 404

    result = facets.query_endpoints(
        conn, run["id"], catalog,
        filters=args["filters"], search=args["search"], sort=args["sort"],
        page=args["page"], page_size=args["page_size"], columns=args["columns"],
    )
    result["run"] = _row_to_dict(run)
    if args["with_facets"]:
        result["facets"] = facets.compute(
            conn, run["id"], catalog, args["filters"], args["search"]
        )
    if args["filters"].get("product"):
        # Say how much of the run can match at all, and which rows made each match.
        from eaglescope.query import products
        values = args["filters"]["product"]
        values = values if isinstance(values, list) else [values]
        result["software_coverage"] = products.coverage(conn, run["id"])
        for row in result.get("rows", []):
            row["product_matches"] = products.matches(
                conn, run["id"], run["project_id"], row["endpoint_key"], values)
    return jsonify(result)


@api.get("/endpoints/products")
def endpoints_products():
    """Product names on a run, with endpoint counts, for the query bar's suggestions."""
    from eaglescope.query import products

    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"products": []}), 404
    return jsonify({"products": products.names(conn, run["id"], run["project_id"])})


@api.route("/endpoints/facets", methods=["GET", "POST"])
def endpoints_facets():
    conn, catalog = get_db(), get_catalog()
    args = _query_args()
    run = resolve_run(conn, args["run"], args["project"])
    if not run:
        return jsonify({"facets": {}}), 404
    return jsonify({
        "facets": facets.compute(
            conn, run["id"], catalog, args["filters"], args["search"],
            fields=(request.get_json(silent=True) or {}).get("fields"),
        )
    })


@api.get("/endpoints/<path:endpoint_key>")
def endpoint_detail(endpoint_key: str):
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    row = conn.execute(
        "SELECT * FROM endpoints WHERE run_id = ? AND endpoint_key = ?",
        (run["id"], endpoint_key),
    ).fetchone()
    if not row:
        return jsonify({"error": f"endpoint not found: {endpoint_key}"}), 404

    record = dict(row)
    for key in ("lists_json", "raw_json", "extra_json", "inconsistent_fields"):
        if record.get(key):
            try:
                record[key.removesuffix("_json")] = json.loads(record[key])
            except json.JSONDecodeError:
                pass

    siblings = [
        dict(r) for r in conn.execute(
            "SELECT endpoint_key, port, scheme, status_code, response_class, title "
            "FROM endpoints WHERE run_id = ? AND host = ? AND endpoint_key != ? "
            "ORDER BY port",
            (run["id"], row["host"], endpoint_key),
        )
    ]
    neighbours = []
    if row["host_ip"]:
        neighbours = [
            dict(r) for r in conn.execute(
                "SELECT DISTINCT host FROM endpoints "
                "WHERE run_id = ? AND host_ip = ? AND host != ? LIMIT 50",
                (run["id"], row["host_ip"], row["host"]),
            )
        ]

    # v2: richer detail for the drawer, no new fetch — same_ip above is
    # host-only; this adds the IP's own correlation record plus the
    # certificate this endpoint presents, if any.
    network = None
    if row["host_ip"]:
        ip_row = conn.execute(
            "SELECT * FROM ip_addresses WHERE run_id = ? AND ip = ?",
            (run["id"], row["host_ip"]),
        ).fetchone()
        if ip_row:
            network = dict(ip_row)
            if network.get("ptr_json"):
                try:
                    network["ptr"] = json.loads(network.pop("ptr_json"))
                except json.JSONDecodeError:
                    network.pop("ptr_json", None)

    cert = None
    same_cert: list[dict] = []
    if record.get("cert_sha256"):
        cert_row = conn.execute(
            "SELECT * FROM certificates WHERE run_id = ? AND cert_sha256 = ?",
            (run["id"], record["cert_sha256"]),
        ).fetchone()
        if cert_row:
            cert = dict(cert_row)
            cert.pop("raw_json", None)
        same_cert = [
            dict(r) for r in conn.execute(
                "SELECT DISTINCT host, port FROM cert_observations "
                "WHERE run_id = ? AND cert_sha256 = ? AND host != ? "
                "ORDER BY host, port LIMIT 50",
                (run["id"], record["cert_sha256"], row["host"]))
        ]

    # Passive evidence for the Technology tab: the software bill, the favicon
    # and JARM fingerprints with how many other endpoints share each, and
    # whether a screenshot exists.
    components = []
    for c in conn.execute(
            "SELECT kind, name, version, sources, evidence FROM endpoint_components "
            "WHERE run_id = ? AND host = ? AND port = ? ORDER BY kind, name, version",
            (run["id"], record["host"], record["port"])):
        item = dict(c)
        item["sources"] = [x for x in item["sources"].split(",") if x]
        components.append(item)

    def shared(column: str, value: str) -> int:
        if not value:
            return 0
        return conn.execute(
            f"SELECT COUNT(*) FROM endpoints WHERE run_id = ? AND {column} = ? "
            "AND endpoint_key != ?", (run["id"], value, endpoint_key)).fetchone()[0]

    fingerprints = {
        "favicon": {
            "hash": record.get("favicon_hash") or "",
            "md5": record.get("favicon_md5") or "",
            "url": record.get("favicon_url") or "",
            "shared_with": shared("favicon_hash", record.get("favicon_hash") or ""),
        },
        "jarm": {
            "hash": record.get("jarm_hash") or "",
            "shared_with": shared("jarm_hash", record.get("jarm_hash") or ""),
        },
    }

    from eaglescope import edition

    checks = []
    if edition.IS_PRO:
        from eaglescope.pro import recheck

        checks = recheck.list_checks(conn, run["project_id"], endpoint_key)

    return jsonify({
        "endpoint": record,
        "same_host": siblings,
        "same_ip": neighbours,
        "network": network,
        "cert": cert,
        "same_cert": same_cert,
        "components": components,
        "fingerprints": fingerprints,
        "screenshot": bool(record.get("screenshot_path")),
        "checks": checks,
        "run": _row_to_dict(run),
    })










@api.get("/evidence/screenshot")
def endpoint_screenshot():
    """The start-page screenshot for one endpoint, served only from the run's
    own evidence folder. The stored path is checked to stay inside it."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    key = request.args.get("endpoint") or ""
    if not run or not key:
        return jsonify({"error": "no such endpoint"}), 404
    row = conn.execute(
        "SELECT screenshot_path FROM endpoints WHERE run_id = ? AND endpoint_key = ?",
        (run["id"], key)).fetchone()
    if not row or not row[0]:
        return jsonify({"error": "no screenshot for this endpoint"}), 404
    base = (get_config().evidence_dir / run["run_key"]).resolve()
    target = (base / row[0]).resolve()
    if base not in target.parents or not target.is_file():
        return jsonify({"error": "the screenshot file is missing"}), 404
    return send_file(target, mimetype="image/png", max_age=0)


@api.get("/gallery")
def gallery():
    """Endpoints with a start-page screenshot, riskiest first, for visual triage.

    Each item carries what a thumbnail needs (status, title, risk) and the key
    that opens the drawer. `q` narrows by host or page title. Paged with
    limit/offset, so a large run does not send every image's details at once.
    """
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    try:
        limit = min(_whole(request.args.get("limit"), "limit", 60), 200)
        offset = _whole(request.args.get("offset"), "offset", 0, 0, 10 ** 9)
    except FilterError:
        return jsonify({"error": "limit and offset must be whole numbers"}), 400
    query = (request.args.get("q") or "").strip().lower()

    where = "run_id = ? AND COALESCE(screenshot_path, '') != ''"
    params: list = [run["id"]]
    if query:
        where += " AND (LOWER(host) LIKE ? OR LOWER(COALESCE(title, '')) LIKE ?)"
        params += [f"%{query}%", f"%{query}%"]
    total = conn.execute(f"SELECT COUNT(*) FROM endpoints WHERE {where}", params).fetchone()[0]
    everything = conn.execute(
        "SELECT COUNT(*) FROM endpoints WHERE run_id = ?", (run["id"],)).fetchone()[0]
    rows = conn.execute(
        "SELECT endpoint_key, host, port, scheme, status_code, title, risk_score, risk_band "
        f"FROM endpoints WHERE {where} "
        "ORDER BY COALESCE(risk_score, -1) DESC, host, port LIMIT ? OFFSET ?",
        [*params, limit, offset]).fetchall()
    return jsonify({
        "run": run["run_key"], "total": total, "all": everything,
        "offset": offset, "limit": limit, "items": [dict(r) for r in rows],
    })


@api.route("/endpoints/export", methods=["GET", "POST"])
def endpoints_export():
    """Export the *filtered* set, not just the current page."""
    import csv
    import io

    conn, catalog = get_db(), get_catalog()
    args = _query_args()
    run = resolve_run(conn, args["run"], args["project"])
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    columns = args["columns"] or catalog.default_visible()
    columns = [c for c in columns if c in catalog]
    fmt = (request.args.get("format") or "csv").lower()
    if fmt == "txt":
        # Plain hosts for other tools: the normalised name only, one per line,
        # each once, still honouring the filter.
        columns = ["host"]

    result = facets.query_endpoints(
        conn, run["id"], catalog,
        filters=args["filters"], search=args["search"], sort=args["sort"],
        columns=columns, full=True,
    )
    rows = result["rows"]

    if fmt == "json":
        return Response(
            json.dumps(rows, indent=2, default=str),
            mimetype="application/json",
            headers={"Content-Disposition":
                     f'attachment; filename="{run["run_key"]}.json"'},
        )

    if fmt == "txt":
        hosts = sorted({str(r.get("host") or "") for r in rows} - {""})
        return Response(
            "".join(h + "\n" for h in hosts),
            mimetype="text/plain",
            headers={"Content-Disposition":
                     f'attachment; filename="{run["run_key"]}-hosts.txt"'},
        )

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({
            c: ("|".join(str(x) for x in row[c])
                if isinstance(row.get(c), list) else row.get(c, ""))
            for c in columns
        })
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition":
                 f'attachment; filename="{run["run_key"]}.csv"'},
    )


@api.get("/hosts")
def hosts():
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"hosts": []}), 404
    rows = []
    for row in conn.execute(
        "SELECT * FROM host_rollup WHERE run_id = ? ORDER BY host", (run["id"],)
    ):
        record = dict(row)
        for key in ("ports_json", "ip_json", "cname_json", "tech_json"):
            if record.get(key):
                try:
                    record[key.removesuffix("_json")] = json.loads(record[key])
                except json.JSONDecodeError:
                    pass
                record.pop(key, None)
        rows.append(record)
    return jsonify({"hosts": rows, "run": _row_to_dict(run)})


@api.get("/summary")
def summary():
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    return jsonify({
        "run": _row_to_dict(run),
        "summary": json.loads(run["summary_json"] or "{}"),
    })


# ── Upload ──────────────────────────────────────────────────────────────────

@api.post("/ingest")
def ingest_upload():
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return jsonify({"error": "no file uploaded"}), 400

    project = request.form.get("project") or "default"
    label = request.form.get("label") or Path(upload.filename).stem
    force = request.form.get("force") in ("1", "true", "on")
    allow_incomplete = request.form.get("allow_incomplete") in ("1", "true", "on")
    allow_drift = request.form.get("allow_drift") in ("1", "true", "on")

    tmp_dir = Path(tempfile.mkdtemp(prefix="eaglescope-upload-"))
    tmp_path = tmp_dir / Path(upload.filename).name
    upload.save(tmp_path)

    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        _JOBS[job_id] = {"state": "running", "step": "reading file", "filename": upload.filename}

    cfg = get_config()

    def worker() -> None:
        from eaglescope.db.connection import connect
        conn = connect(cfg.db_path)
        try:
            with _JOBS_LOCK:
                _JOBS[job_id]["step"] = "normalising and enriching"
            result = pipeline.ingest(
                conn, cfg, tmp_path, project=project, label=label,
                force=force, allow_incomplete=allow_incomplete,
                allow_drift=allow_drift,
                # The temp file was written by this request, so its mtime says
                # nothing about whether the scan had finished.
                trust_mtime=False,
            )
            with _JOBS_LOCK:
                _JOBS[job_id] = {
                    "state": "done",
                    "run_id": result.run_id,
                    "run_key": result.run_key,
                    "endpoint_count": result.endpoint_count,
                    "host_count": result.host_count,
                    "row_count": result.row_count,
                    "collapse": result.collapse,
                    "warnings": result.warnings,
                    "summary": result.summary,
                }
        except pipeline.DuplicateRun as exc:
            with _JOBS_LOCK:
                _JOBS[job_id] = {
                    "state": "duplicate",
                    "message": str(exc),
                    "run_id": exc.existing["run_id"],
                    # Named here too, so the UI never has to infer which override
                    # applies from the state string.
                    "override": "force",
                }
        except pipeline.IncompleteScan as exc:
            with _JOBS_LOCK:
                _JOBS[job_id] = {
                    "state": "incomplete",
                    "message": str(exc),
                    "warnings": exc.warnings,
                    # WHICH override ungates this. A truncated-looking file and a
                    # suspicious change in scale both land here but need different
                    # flags, and offering the wrong one gives the user a button
                    # that can never succeed.
                    "override": exc.override,
                }
        except Exception as exc:  # surfaced to the UI rather than swallowed
            with _JOBS_LOCK:
                _JOBS[job_id] = {"state": "error", "message": f"{type(exc).__name__}: {exc}"}
        finally:
            conn.close()

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"job_id": job_id, "state": "running"}), 202


@api.get("/ingest/<job_id>")
def ingest_status(job_id: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if job is None:
        return jsonify({"error": "unknown job"}), 404
    return jsonify(job)


# ── Phase 2: findings, rules, risk ──────────────────────────────────────────

SEVERITY_SORT = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _ruleset():
    """The rules in effect. Cached, but reloaded when the admin's weight changes are saved
    (the cache is keyed on the weights file's modification time)."""
    cfg = get_config()
    from flask import current_app

    from eaglescope.scoring.rules import load_ruleset, weights_path
    key = "EAGLESCOPE_RULESET"
    weights_file = weights_path(cfg.data_dir)
    stamp = weights_file.stat().st_mtime_ns if weights_file.exists() else 0
    cached = current_app.config.get(key)
    if cached is None or cached[0] != stamp:
        cached = (stamp, load_ruleset(cfg.config_dir, data_dir=cfg.data_dir))
        current_app.config[key] = cached
    return cached[1]


@api.get("/rules")
def rules():
    """The rule set, so the UI can show a rule's own definition beside its
    findings rather than asking the reader to trust a number."""
    from eaglescope.scoring.rules import describe_template

    ruleset = _ruleset()
    payload = ruleset.as_dict()

    # These are DEFINITIONS, with no endpoint to fill them, so a raw
    # `{vuln_summary}` would read as a broken template. Placeholders become what
    # they stand for; a scored finding still substitutes the observed value.
    for rule in payload["rules"]:
        for field in ("why", "remediation", "exec_line", "title"):
            if rule.get(field):
                rule[field] = describe_template(rule[field])

    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if run:
        fired = {
            r["rule_id"]: r["n"] for r in conn.execute(
                "SELECT rule_id, COUNT(*) n FROM findings "
                "WHERE last_seen_run_id = ? GROUP BY 1", (run["id"],))
        }
        total = conn.execute(
            "SELECT COUNT(*) n FROM asset_scores WHERE run_id = ? AND excluded = 0",
            (run["id"],)).fetchone()["n"]
        for rule in payload["rules"]:
            rule["fired_on_hosts"] = fired.get(rule["id"], 0)
        payload["scored_endpoints"] = total
        payload["run"] = _row_to_dict(run)
    return jsonify(payload)


@api.get("/findings")
def findings():
    conn = get_db()
    sql = (
        "SELECT f.*, p.slug AS project_slug FROM findings f "
        "JOIN projects p ON p.id = f.project_id WHERE 1=1"
    )
    params: list = []
    if request.args.get("project"):
        sql += " AND p.slug = ?"
        params.append(request.args["project"])
    for field, column in (("severity", "f.severity"), ("status", "f.status"),
                          ("rule", "f.rule_id"), ("host", "f.asset_key")):
        values = request.args.getlist(field)
        if values:
            placeholders = ",".join("?" for _ in values)
            sql += f" AND {column} IN ({placeholders})"
            params.extend(values)

    rows = []
    for row in conn.execute(sql, params):
        record = dict(row)
        try:
            record["detail"] = json.loads(record.pop("detail_json") or "{}")
        except json.JSONDecodeError:
            record["detail"] = {}
        rows.append(record)

    rows.sort(key=lambda r: (SEVERITY_SORT.get(r["severity"], 9),
                             -(r["detail"].get("max_score") or 0), r["rule_id"]))

    ruleset = _ruleset()
    rule_index = {r.id: r.as_dict() for r in ruleset.rules}
    by_rule: dict[str, dict] = {}
    for record in rows:
        group = by_rule.setdefault(record["rule_id"], {
            "rule_id": record["rule_id"],
            "rule": rule_index.get(record["rule_id"]),
            "severity": record["severity"],
            "confidence": record["confidence"],
            "title": record["title"],
            "findings": [],
            "host_count": 0,
            "endpoint_count": 0,
            "max_score": 0,
        })
        group["findings"].append(record)
        group["host_count"] += 1
        group["endpoint_count"] += record["detail"].get("endpoint_count", 0)
        group["max_score"] = max(group["max_score"],
                                 record["detail"].get("max_score") or 0)

    grouped = sorted(
        by_rule.values(),
        key=lambda g: (SEVERITY_SORT.get(g["severity"], 9), -g["host_count"]),
    )

    counts: dict[str, int] = {}
    for record in rows:
        counts[record["severity"]] = counts.get(record["severity"], 0) + 1

    return jsonify({
        "findings": rows,
        "grouped": grouped,
        "total": len(rows),
        "by_severity": {
            k: counts[k] for k in ("critical", "high", "medium", "low", "info")
            if k in counts
        },
        "open": sum(1 for r in rows if r["status"] == "open"),
        "resolved": sum(1 for r in rows if r["status"] == "resolved"),
        "acknowledged": sum(1 for r in rows if r["status"] == "ack"),
    })


@api.post("/findings/<int:finding_id>/status")
def set_finding_status(finding_id: int):
    body = request.get_json(silent=True) or {}
    status = body.get("status")
    if status not in ("open", "ack", "resolved"):
        return jsonify({"error": "status must be open, ack, or resolved"}), 400

    from eaglescope.ingest.store import now_iso
    conn = get_db()
    row = conn.execute("SELECT id FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        return jsonify({"error": "finding not found"}), 404

    conn.execute(
        "UPDATE findings SET status = ?, ack_by = ?, ack_note = ?, ack_at = ?, "
        "updated_at = ? WHERE id = ?",
        (status, body.get("by") or "local", body.get("note"),
         now_iso() if status == "ack" else None, now_iso(), finding_id),
    )
    conn.commit()
    return jsonify({"ok": True, "status": status})


@api.get("/score/<path:endpoint_key>")
def score_detail(endpoint_key: str):
    """The full trace behind one endpoint's score."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    row = conn.execute(
        "SELECT * FROM asset_scores WHERE run_id = ? AND endpoint_key = ?",
        (run["id"], endpoint_key),
    ).fetchone()
    if row is None:
        return jsonify({"error": f"no score for {endpoint_key}"}), 404

    record = dict(row)
    for key in ("contributions_json", "modifiers_json", "skipped_json"):
        try:
            record[key.removesuffix("_json")] = json.loads(record.pop(key) or "[]")
        except json.JSONDecodeError:
            record[key.removesuffix("_json")] = []

    ruleset = _ruleset()
    record["buckets_meta"] = ruleset.buckets
    record["bands"] = ruleset.bands
    return jsonify(record)


@api.get("/risk")
def risk_summary():
    """Headline risk numbers for the overview."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    try:
        stored = json.loads(run["risk_summary_json"] or "{}")
    except (json.JSONDecodeError, IndexError, KeyError):
        stored = {}

    bands = {
        r["band"]: r["n"] for r in conn.execute(
            "SELECT band, COUNT(*) n FROM asset_scores WHERE run_id = ? "
            "AND excluded = 0 GROUP BY 1", (run["id"],))
    }
    worst = {
        r["worst_severity"]: r["n"] for r in conn.execute(
            "SELECT worst_severity, COUNT(*) n FROM asset_scores WHERE run_id = ? "
            "AND excluded = 0 AND worst_severity != '' GROUP BY 1", (run["id"],))
    }
    # Each host's bucket scores are the worst endpoint's in that bucket, the same
    # way its total is the worst endpoint's total. Coverage is the least-collected
    # endpoint, so one unverified endpoint is not hidden by its neighbours.
    top_hosts = [
        dict(r) for r in conn.execute(
            """SELECT h.host, h.host_display, h.risk_score, h.risk_band,
                      h.finding_count, h.env, h.zone,
                      (SELECT MAX(e.exposure) FROM endpoints e WHERE e.run_id = h.run_id
                        AND e.host = h.host AND e.risk_excluded = 0) AS exposure,
                      (SELECT MAX(e.hygiene) FROM endpoints e WHERE e.run_id = h.run_id
                        AND e.host = h.host AND e.risk_excluded = 0) AS hygiene,
                      (SELECT MAX(e.sensitivity) FROM endpoints e WHERE e.run_id = h.run_id
                        AND e.host = h.host AND e.risk_excluded = 0) AS sensitivity,
                      (SELECT MAX(e.known_exploitation) FROM endpoints e WHERE e.run_id = h.run_id
                        AND e.host = h.host AND e.risk_excluded = 0) AS known_exploitation,
                      (SELECT MIN(e.risk_coverage) FROM endpoints e WHERE e.run_id = h.run_id
                        AND e.host = h.host AND e.risk_excluded = 0) AS coverage
                 FROM host_rollup h WHERE h.run_id = ?
                ORDER BY h.risk_score DESC LIMIT 10""",
            (run["id"],))
    ]
    top_endpoints = [
        dict(r) for r in conn.execute(
            "SELECT endpoint_key, risk_score, risk_band, worst_severity, "
            "top_finding, finding_count FROM endpoints WHERE run_id = ? "
            "AND risk_excluded = 0 ORDER BY risk_score DESC LIMIT 10", (run["id"],))
    ]

    ruleset = _ruleset()
    order = ["critical", "high", "medium", "low", "info"]
    return jsonify({
        "run": _row_to_dict(run),
        "residual_risk": stored.get("residual_risk", {}),
        "by_band": {k: bands[k] for k in order if k in bands},
        "by_worst_severity": {k: worst[k] for k in order if k in worst},
        "findings": {
            "total": stored.get("total", 0),
            "by_severity": stored.get("by_severity", {}),
            "by_rule": stored.get("by_rule", {}),
            "affected_hosts": stored.get("affected_hosts", 0),
            "lifecycle": stored.get("finding_lifecycle", {}),
        },
        "skipped_rules": stored.get("skipped_rules", []),
        "top_hosts": top_hosts,
        "top_endpoints": top_endpoints,
        # sqlite3.Row has no .get(), so this cannot be simplified.
        "rules_hash": (run["rules_hash"]
                       if "rules_hash" in run.keys() else None),
        "bands": ruleset.bands,
        "buckets": ruleset.buckets,
        "scan_quality": scan_quality.assess(conn, run),
    })


# ── Phase 3: executive view ─────────────────────────────────────────────────

@api.get("/exec")
def executive():
    """Everything the executive page needs, in one request.

    Assembled server-side so the numbers on the page and the sentences beside
    them cannot drift apart.
    """
    from eaglescope.analytics import kpis, narrative

    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    payload = kpis.build(conn, run, _ruleset())
    payload["narrative"] = narrative.build(payload)
    return jsonify(payload)


@api.get("/visuals")
def visuals():
    """Dashboard chart data: finding age, scan health, posture radar, finding flow,
    host treemap and bubble, and port exposure, for one run."""
    from eaglescope.analytics import visuals as visual_data

    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    return jsonify(visual_data.build(conn, run))



# ── Phase 4: changes and trends ─────────────────────────────────────────────

@api.get("/changes")
def changes():
    """Field-level changes for a run, grouped by asset."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    include_noisy = request.args.get("noisy") in ("1", "true")
    kinds = request.args.getlist("type") or None
    severities = request.args.getlist("severity") or None

    sql = "SELECT * FROM changes WHERE run_id = ?"
    params: list = [run["id"]]
    if not include_noisy:
        sql += " AND is_noisy = 0"
    if kinds:
        sql += f" AND change_type IN ({','.join('?' for _ in kinds)})"
        params.extend(kinds)
    if severities:
        sql += f" AND severity IN ({','.join('?' for _ in severities)})"
        params.extend(severities)
    sql += " ORDER BY asset_key, field"

    rows = []
    for row in conn.execute(sql, params):
        record = dict(row)
        for key in ("before_json", "after_json", "added_json", "removed_json"):
            raw = record.pop(key, None)
            if raw:
                try:
                    record[key.removesuffix("_json")] = json.loads(raw)
                except json.JSONDecodeError:
                    record[key.removesuffix("_json")] = raw
        rows.append(record)

    # Group per asset so one endpoint with six changed fields reads as one entry.
    grouped: dict[str, dict] = {}
    for record in rows:
        entry = grouped.setdefault(record["asset_key"], {
            "asset_key": record["asset_key"],
            "host": record["host"],
            "change_type": record["change_type"],
            "fields": [],
            "worst_severity": "info",
            "direction": "lateral",
            "classification_only": True,
        })
        if record["field"]:
            entry["fields"].append(record)
        if not record["is_classification"]:
            entry["classification_only"] = False
            if SEVERITY_SORT.get(record["severity"], 9) < \
                    SEVERITY_SORT.get(entry["worst_severity"], 9):
                entry["worst_severity"] = record["severity"]
            if record["direction"] == "worse":
                entry["direction"] = "worse"
            elif record["direction"] == "better" and entry["direction"] != "worse":
                entry["direction"] = "better"

    order = {"added": 0, "returned": 1, "removed": 2, "modified": 3}
    assets = sorted(
        grouped.values(),
        key=lambda e: (order.get(e["change_type"], 9),
                       SEVERITY_SORT.get(e["worst_severity"], 9),
                       e["asset_key"]),
    )

    try:
        summary = json.loads(run["diff_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        summary = {}

    flapping = [
        dict(r) for r in conn.execute(
            "SELECT asset_key, presence, flap_count, stability, runs_seen "
            "FROM asset_presence WHERE project_id = ? AND asset_kind = 'endpoint' "
            "AND is_flapping = 1 ORDER BY flap_count DESC LIMIT 100",
            (run["project_id"],))
    ]

    prev = None
    if run["prev_run_id"]:
        prev_row = conn.execute("SELECT id, run_key, label, started_at FROM runs "
                                "WHERE id = ?", (run["prev_run_id"],)).fetchone()
        prev = dict(prev_row) if prev_row else None

    return jsonify({
        "run": _row_to_dict(run),
        "previous_run": prev,
        "summary": summary,
        "assets": assets,
        "total_changes": len(rows),
        "flapping": flapping,
        "rules_changed": bool(
            prev and run["rules_hash"] and prev_row
            and conn.execute("SELECT rules_hash FROM runs WHERE id = ?",
                             (run["prev_run_id"],)).fetchone()["rules_hash"]
            != run["rules_hash"]),
    })


@api.get("/diff")
def arbitrary_diff():
    """Compare any two runs on demand.

    Same function the ingest path uses, with persistence off — so "versus the
    January baseline" works, not only "versus last week".
    """
    from eaglescope.ingest import diff as diff_mod

    conn = get_db()
    cfg = get_config()
    to_run = resolve_run(conn, request.args.get("to"), request.args.get("project"))
    if not to_run:
        return jsonify({"error": "no runs ingested yet"}), 404

    which = request.args.get("from") or "prev"
    if which == "prev":
        from_id = diff_mod.previous_run_id(conn, to_run["project_id"], to_run["id"])
    elif which == "first":
        row = conn.execute(
            "SELECT id FROM runs WHERE project_id = ? AND duplicate_of IS NULL "
            "ORDER BY COALESCE(started_at,''), id LIMIT 1",
            (to_run["project_id"],)).fetchone()
        from_id = row["id"] if row else None
    else:
        from_row = resolve_run(conn, which, request.args.get("project"))
        from_id = from_row["id"] if from_row else None

    if from_id is None:
        return jsonify({
            "error": "nothing to compare against",
            "summary": {"baseline": True,
                        "note": "This is the earliest run for this project."},
        }), 200
    if from_id == to_run["id"]:
        return jsonify({"error": "cannot compare a run with itself"}), 400

    summary = diff_mod.diff_runs(conn, to_run["project_id"], to_run["id"],
                                 from_id, cfg.diff, persist=False)
    from_row = conn.execute("SELECT id, run_key, label, started_at FROM runs "
                            "WHERE id = ?", (from_id,)).fetchone()
    return jsonify({
        "from": dict(from_row) if from_row else None,
        "to": _row_to_dict(to_run),
        "summary": summary,
    })


@api.get("/trends")
def trends():
    from eaglescope.ingest import timeseries

    conn = get_db()
    project = request.args.get("project")
    if project:
        row = conn.execute("SELECT id FROM projects WHERE slug = ?",
                           (project,)).fetchone()
        project_id = row["id"] if row else None
    else:
        run = resolve_run(conn, None, None)
        project_id = run["project_id"] if run else None

    if project_id is None:
        return jsonify({"error": "no project found"}), 404

    metric = request.args.get("metric")
    dim = request.args.get("dim", "all")
    limit = min(_whole(request.args.get("limit"), "limit", 24), 500)

    if metric:
        return jsonify({
            "metric": metric, "dim": dim,
            "series": timeseries.series(conn, project_id, metric, dim, limit),
        })

    # Default bundle: the metrics the executive and trends pages need.
    headline = [
        "hosts", "real_endpoints", "hosts_needing_attention",
        "posture_index_host", "posture_index_endpoint", "findings_total",
        "findings_critical", "findings_high", "no_waf_hosts",
        "origin_exposed_hosts", "remote_access", "mgmt_surfaces",
        "eol_hosts", "takeover_candidates", "nonprod_exposed",
        "changes_added", "changes_removed", "changes_modified",
        "scan_unanswered_pct", "scan_unresolved_pct", "scan_collectors_skipped",
    ]
    labels = {
        m["key"]: m.get("label", m["key"])
        for m in (get_config().diff.get("metrics") or [])
    }
    labels.update({
        "scan_unanswered_pct": "Endpoints with no answer (%)",
        "scan_unresolved_pct": "Hostnames with no address (%)",
        "scan_collectors_skipped": "Collectors skipped",
    })
    out = {}
    for name in headline:
        points = timeseries.series(conn, project_id, name, "all", limit)
        if points:
            out[name] = {"label": labels.get(name, name.replace("_", " ")),
                         "points": points}

    runs = [
        dict(r) for r in conn.execute(
            "SELECT id, run_key, label, started_at, incomplete, rules_hash "
            "FROM runs WHERE project_id = ? AND duplicate_of IS NULL "
            "ORDER BY COALESCE(started_at,''), id", (project_id,))
    ]
    return jsonify({
        "runs": runs[-limit:],
        "metrics": out,
        "available": timeseries.available_metrics(conn, project_id),
        "enough_runs": len(runs) >= 2,
    })


@api.get("/history/<path:endpoint_key>")
def endpoint_history(endpoint_key: str):
    """When each attribute of one endpoint last changed."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    rows = [
        dict(r) for r in conn.execute(
            """SELECT h.field, h.run_id, h.value_json, h.changed_at,
                      r.run_key, r.label, r.started_at
                 FROM asset_attr_history h JOIN runs r ON r.id = h.run_id
                WHERE h.project_id = ? AND h.asset_key = ?
                ORDER BY COALESCE(r.started_at,''), h.field""",
            (run["project_id"], endpoint_key))
    ]
    for row in rows:
        try:
            row["value"] = json.loads(row.pop("value_json") or "null")
        except json.JSONDecodeError:
            row["value"] = row.pop("value_json", None)

    presence = conn.execute(
        "SELECT * FROM asset_presence WHERE project_id = ? AND asset_kind = "
        "'endpoint' AND asset_key = ?", (run["project_id"], endpoint_key)
    ).fetchone()

    scores = [
        dict(r) for r in conn.execute(
            """SELECT s.run_id, s.score, s.band, r.run_key, r.label, r.started_at
                 FROM asset_scores s JOIN runs r ON r.id = s.run_id
                WHERE s.endpoint_key = ? AND r.project_id = ?
                ORDER BY COALESCE(r.started_at,''), r.id""",
            (endpoint_key, run["project_id"]))
    ]

    return jsonify({
        "endpoint_key": endpoint_key,
        "changes": rows,
        "presence": dict(presence) if presence else None,
        "scores": scores,
    })


# ── v2: network & certificate correlation ───────────────────────────────────
#
# Empty (not absent) on any run that never opted into "Correlate assets" —
# the new tables simply have no rows for that run_id, so every route below
# degrades to an empty list/404 exactly like querying `endpoints` for a run
# that hasn't been ingested yet. No special-casing needed.

def _paginate(request) -> tuple[int, int]:
    page = _whole(request.args.get("page"), "page", 1)
    page_size = min(500, _whole(request.args.get("page_size"), "page_size", 100))
    return page, page_size


@api.get("/network/summary")
def network_summary():
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    rid = run["id"]
    one = lambda sql: conn.execute(sql, (rid,)).fetchone()[0]  # noqa: E731
    collectors = [dict(r) for r in conn.execute(
        "SELECT * FROM run_collectors WHERE run_id = ?", (rid,))]
    return jsonify({
        "run": _row_to_dict(run),
        "correlated": bool(run["correlated"]),
        "collectors": collectors,
        "unique_ips": one("SELECT COUNT(*) FROM ip_addresses WHERE run_id = ?"),
        "unique_cidrs": one("SELECT COUNT(*) FROM cidr_blocks WHERE run_id = ?"),
        "certificates": one("SELECT COUNT(*) FROM certificates WHERE run_id = ?"),
        "certs_expiring_30d": one(
            "SELECT COUNT(*) FROM certificates WHERE run_id = ? "
            "AND days_remaining BETWEEN 0 AND 30"),
        "certs_broken": one(
            "SELECT COUNT(*) FROM certificates WHERE run_id = ? "
            "AND (expired OR self_signed OR mismatched OR untrusted)"),
        "hosts_in_claimable_ranges": one(
            "SELECT COUNT(*) FROM ip_addresses WHERE run_id = ? "
            "AND in_claimable_range"),
        "foreign_shared_ips": one(
            "SELECT COUNT(*) FROM ip_addresses WHERE run_id = ? "
            "AND foreign_domain_count > 0"),
        "discovered_new_names": one(
            "SELECT COUNT(*) FROM cert_names WHERE run_id = ? "
            "AND discovered_new AND NOT in_scope"),
    })


@api.get("/network/ips")
def network_ips():
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"rows": [], "total": 0}), 404
    page, page_size = _paginate(request)
    total = conn.execute(
        "SELECT COUNT(*) FROM ip_addresses WHERE run_id = ?", (run["id"],)
    ).fetchone()[0]
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM ip_addresses WHERE run_id = ? "
        "ORDER BY foreign_domain_count DESC, ip "
        "LIMIT ? OFFSET ?",
        (run["id"], page_size, (page - 1) * page_size),
    )]
    for r in rows:
        if r.get("ptr_json"):
            try:
                r["ptr"] = json.loads(r.pop("ptr_json"))
            except json.JSONDecodeError:
                r.pop("ptr_json", None)
    return jsonify({"rows": rows, "total": total, "page": page, "page_size": page_size,
                    "run": _row_to_dict(run)})


@api.get("/network/ips/<path:ip>")
def network_ip_detail(ip: str):
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    row = conn.execute(
        "SELECT * FROM ip_addresses WHERE run_id = ? AND ip = ?",
        (run["id"], ip),
    ).fetchone()
    if not row:
        return jsonify({"error": f"address not found in this run: {ip}"}), 404

    record = dict(row)
    if record.get("ptr_json"):
        try:
            record["ptr"] = json.loads(record.pop("ptr_json"))
        except json.JSONDecodeError:
            record.pop("ptr_json", None)

    hostnames = [
        dict(r) for r in conn.execute(
            "SELECT DISTINCT name, record_type, in_scope FROM dns_records "
            "WHERE run_id = ? AND value = ? ORDER BY name",
            (run["id"], ip))
    ]
    endpoints = [
        dict(r) for r in conn.execute(
            "SELECT endpoint_key, host, port, scheme, status_code, response_class "
            "FROM endpoints WHERE run_id = ? AND host_ip = ? ORDER BY host, port",
            (run["id"], ip))
    ]
    certs = [
        dict(r) for r in conn.execute(
            "SELECT DISTINCT c.* FROM certificates c "
            "JOIN cert_observations o ON o.cert_sha256 = c.cert_sha256 "
            "AND o.run_id = c.run_id WHERE c.run_id = ? AND o.ip = ?",
            (run["id"], ip))
    ]
    return jsonify({
        "ip": record, "hostnames": hostnames, "endpoints": endpoints,
        "certificates": certs, "run": _row_to_dict(run),
    })


@api.get("/network/cidrs")
def network_cidrs():
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"rows": [], "total": 0}), 404
    page, page_size = _paginate(request)
    total = conn.execute(
        "SELECT COUNT(*) FROM cidr_blocks WHERE run_id = ?", (run["id"],)
    ).fetchone()[0]
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM cidr_blocks WHERE run_id = ? "
        "ORDER BY observed_ip_count DESC, cidr LIMIT ? OFFSET ?",
        (run["id"], page_size, (page - 1) * page_size),
    )]
    return jsonify({"rows": rows, "total": total, "page": page, "page_size": page_size,
                    "run": _row_to_dict(run)})


@api.get("/network/cidrs/<path:cidr>")
def network_cidr_detail(cidr: str):
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    row = conn.execute(
        "SELECT * FROM cidr_blocks WHERE run_id = ? AND cidr = ?",
        (run["id"], cidr),
    ).fetchone()
    if not row:
        return jsonify({"error": f"range not found in this run: {cidr}"}), 404

    record = dict(row)
    ips = [
        dict(r) for r in conn.execute(
            "SELECT * FROM ip_addresses WHERE run_id = ? "
            "AND ip_sort_key BETWEEN ? AND ? ORDER BY ip_sort_key LIMIT 500",
            (run["id"], record["ip_start_key"], record["ip_end_key"]))
    ]
    return jsonify({"cidr": record, "ips": ips, "run": _row_to_dict(run)})


@api.get("/certs")
def certs_list():
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"rows": [], "total": 0}), 404
    page, page_size = _paginate(request)
    where = "run_id = ?"
    params: list[Any] = [run["id"]]
    status = request.args.get("status")
    if status == "expired":
        where += " AND expired"
    elif status == "self_signed":
        where += " AND self_signed"
    elif status == "mismatched":
        where += " AND mismatched"
    elif status == "broken":
        where += " AND (expired OR self_signed OR mismatched OR untrusted)"
    total = conn.execute(f"SELECT COUNT(*) FROM certificates WHERE {where}",
                        params).fetchone()[0]
    rows = [dict(r) for r in conn.execute(
        f"SELECT * FROM certificates WHERE {where} "
        f"ORDER BY days_remaining IS NULL, days_remaining ASC "
        f"LIMIT ? OFFSET ?",
        (*params, page_size, (page - 1) * page_size),
    )]
    for r in rows:
        r.pop("raw_json", None)
    return jsonify({"rows": rows, "total": total, "page": page, "page_size": page_size,
                    "run": _row_to_dict(run)})


@api.get("/certs/<sha256>")
def cert_detail(sha256: str):
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    row = conn.execute(
        "SELECT * FROM certificates WHERE run_id = ? AND cert_sha256 = ?",
        (run["id"], sha256),
    ).fetchone()
    if not row:
        return jsonify({"error": f"certificate not found in this run: {sha256}"}), 404

    record = dict(row)
    if record.get("raw_json"):
        try:
            record["raw"] = json.loads(record.pop("raw_json"))
        except json.JSONDecodeError:
            record.pop("raw_json", None)

    names = [
        dict(r) for r in conn.execute(
            "SELECT * FROM cert_names WHERE run_id = ? AND cert_sha256 = ? "
            "ORDER BY name", (run["id"], sha256))
    ]
    observations = [
        dict(r) for r in conn.execute(
            "SELECT * FROM cert_observations WHERE run_id = ? AND cert_sha256 = ? "
            "ORDER BY host, port", (run["id"], sha256))
    ]
    return jsonify({
        "certificate": record, "names": names, "observations": observations,
        "run": _row_to_dict(run),
    })


_FIRST_CERT_NAME = (
    "SELECT r.id, r.label, r.run_key, r.started_at FROM cert_names n JOIN runs r ON r.id = n.run_id "
    "WHERE r.project_id = ? AND n.name = ? AND NOT n.in_scope "
    "ORDER BY r.started_at, r.id LIMIT 1")
_FIRST_PTR_NAME = (
    "SELECT r.id, r.label, r.run_key, r.started_at FROM dns_records d JOIN runs r ON r.id = d.run_id "
    "WHERE r.project_id = ? AND d.name = ? AND d.record_type = 'PTR' AND NOT d.in_scope "
    "ORDER BY r.started_at, r.id LIMIT 1")


def _first_seen(conn, project_id, sql: str, name: str) -> dict:
    """When a name was first found in this project, and in which scan."""
    row = conn.execute(sql, (project_id, name)).fetchone()
    if row is None:
        return {"first_seen_at": None, "first_seen_scan": None, "first_seen_run_id": None}
    return {"first_seen_at": row["started_at"], "first_seen_scan": row["label"] or row["run_key"],
            "first_seen_run_id": row["id"]}


@api.get("/network/discovered")
def network_discovered():
    """Assets this scan found evidence of but never directly enumerated —
    domains named in a certificate's SAN list, and hostnames found via
    reverse DNS. Each row carries its provenance and can be handed straight
    to the next scan's target list."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"rows": []}), 404

    via_cert = [
        dict(r) for r in conn.execute(
            "SELECT DISTINCT name, cert_sha256 FROM cert_names "
            "WHERE run_id = ? AND discovered_new AND NOT in_scope AND NOT is_wildcard "
            "ORDER BY name", (run["id"],))
    ]
    for r in via_cert:
        r["via"] = "certificate"
        r.update(_first_seen(conn, run["project_id"], _FIRST_CERT_NAME, r["name"]))
        # The in-scope hosts that presented this certificate: the link between the name and the scan.
        cert = conn.execute("SELECT subject_cn FROM certificates WHERE run_id = ? AND cert_sha256 = ?",
                            (run["id"], r["cert_sha256"])).fetchone()
        r["cert_cn"] = cert["subject_cn"] if cert else None
        seen = conn.execute(
            "SELECT DISTINCT host, port FROM cert_observations WHERE run_id = ? AND cert_sha256 = ? "
            "ORDER BY host, port LIMIT 6", (run["id"], r["cert_sha256"])).fetchall()
        r["seen_on"] = [f"{s['host']}:{s['port']}" for s in seen]

    via_ptr = [
        dict(r) for r in conn.execute(
            "SELECT DISTINCT name, value AS ip FROM dns_records "
            "WHERE run_id = ? AND record_type = 'PTR' AND NOT in_scope "
            "ORDER BY name", (run["id"],))
    ]
    for r in via_ptr:
        r["via"] = "reverse_dns"
        r.update(_first_seen(conn, run["project_id"], _FIRST_PTR_NAME, r["name"]))
        # The in-scope names that resolve to the same address: the link between this name and the scan.
        same = conn.execute(
            "SELECT DISTINCT name FROM dns_records WHERE run_id = ? AND record_type = 'A' "
            "AND value = ? AND in_scope ORDER BY name LIMIT 6", (run["id"], r["ip"])).fetchall()
        r["seen_on"] = [s["name"] for s in same]

    return jsonify({"rows": via_cert + via_ptr, "run": _row_to_dict(run)})


@api.get("/scoring/weights")
def scoring_weights_get():
    """The rule points and bucket caps that the scores are built from."""
    from eaglescope.scoring import weights
    from eaglescope.scoring.rules import RuleError

    cfg = get_config()
    try:
        return jsonify(weights.read_weights(cfg.config_dir, cfg.data_dir))
    except RuleError as exc:
        return jsonify({"error": str(exc)}), 500


@api.put("/scoring/weights")
def scoring_weights_put():
    """Change rule points and bucket caps. Admin only. Refused unless the result validates."""
    from eaglescope.scoring import weights
    from eaglescope.scoring.rules import RuleError

    refused = _admin_or_refuse()
    if refused:
        return refused
    body = request.get_json(silent=True) or {}
    conn = get_db()
    principal = _actor()
    try:
        cfg = get_config()
        result = weights.save_weights(cfg.config_dir, body.get("points") or {},
                                      body.get("caps") or {}, data_dir=cfg.data_dir)
    except RuleError as exc:
        return _verify_refuse(400, str(exc))
    accounts.audit(conn, "scoring.weights", "ok", username=principal["username"],
                   detail=f"{len(body.get('points') or {})} rule points, {len(body.get('caps') or {})} caps",
                   source="api")
    result["note"] = ("Saved. New scans use these weights. Existing scores update when you run "
                      "`eaglescope rescore`.")
    return jsonify(result)


# One-hop graph traversal: one shape for every node kind (ip/cidr/cert/host),
# so a single frontend component renders any of them instead of four bespoke
# views. Depth is deliberately capped at 1 with a hard result limit — an
# ungated Cloudflare IP or a wildcard cert can have thousands of edges.
_GRAPH_LIMIT = 200

# The whole-estate map. Past a few hundred nodes a force-directed picture stops
# being readable, so the map keeps the highest-risk hosts and says how many it
# left out, rather than drawing everything and calling it a map.
_MAP_DEFAULT_NODES = 300
_MAP_MAX_NODES = 1000
_SEVERITY_RANK = ["critical", "high", "medium", "low", "info"]


def _worse_severity(current: str | None, candidate: str | None) -> str | None:
    if not candidate:
        return current
    if not current:
        return candidate
    rank = {name: i for i, name in enumerate(_SEVERITY_RANK)}
    return candidate if rank.get(candidate, 99) < rank.get(current, 99) else current


def _looks_like_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@api.get("/disclaimer")
def disclaimer_status():
    """Whether this installation still needs the disclaimer accepted, and its text."""
    from eaglescope import disclaimer

    return jsonify(disclaimer.status(get_db()))


@api.post("/disclaimer/accept")
def disclaimer_accept():
    from eaglescope import disclaimer

    conn = get_db()
    principal = _actor()
    data = disclaimer.accept(conn, principal["username"])
    accounts.audit(conn, "disclaimer.accept", "ok", username=principal["username"],
                   detail=f"major {data['major']}", source="api")
    return jsonify(data)


@api.get("/edition")
def edition_info():
    """Which build this is, and the banner text for the Trail (None in Pro)."""
    from eaglescope import edition

    return jsonify(edition.info())


@api.get("/docs")
def docs_list():
    from eaglescope import docs_view

    return jsonify({"docs": docs_view.catalogue()})


@api.get("/docs/<name>")
def docs_read(name: str):
    from flask import current_app

    from eaglescope import docs_view

    page = docs_view.render(get_config().config_dir.parent, name, current_app)
    if page is None:
        return jsonify({"error": "no such document"}), 404
    return jsonify({"id": name, "title": docs_view.DOCS[name][0], "html": page})




@api.get("/email-auth")
def email_auth_list():
    """SPF, DKIM and DMARC of each typed domain in a run (scan/email_auth.py). Empty when the
    scan did not run the check. DNS results only: nothing here was sent to a mail server."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    def parsed(value, default):
        try:
            return json.loads(value) if value else default
        except json.JSONDecodeError:
            return default

    domains = [{
        "domain": row["domain"],
        "spf": parsed(row["spf_json"], None),
        "dmarc": parsed(row["dmarc_json"], None),
        "dkim": parsed(row["dkim_json"], {"selectors": [], "tried": 0}),
        "findings": parsed(row["findings_json"], []),
    } for row in conn.execute(
        "SELECT domain, spf_json, dmarc_json, dkim_json, findings_json FROM domain_email_auth"
        " WHERE run_id = ? ORDER BY domain", (run["id"],))]
    return jsonify({"run_id": run["id"], "domains": domains})


@api.get("/devices")
def devices_list():
    """Every host of a run as a device: its type, product, services and worst risk.
    Filters: kind (comma list), product (contains), port (a number), nonweb=1, q (host, IP, title or service)."""
    from eaglescope.devices import build_devices, kind_labels

    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    data = build_devices(conn, run["id"])
    kinds = {k.strip() for k in (request.args.get("kind") or "").split(",") if k.strip()}
    product = (request.args.get("product") or "").strip().lower()
    q = (request.args.get("q") or "").strip().lower()
    port_text = (request.args.get("port") or "").strip()
    try:
        port = int(port_text) if port_text else None
    except ValueError:
        return jsonify({"error": "port must be a number"}), 400
    nonweb = (request.args.get("nonweb") or "") in ("1", "true", "yes")
    out = []
    for dev in data["devices"]:
        if kinds and dev["kind"] not in kinds:
            continue
        if product and product not in (dev["product"] or "").lower():
            continue
        if port is not None and not any(s["port"] == port for s in dev["services"]):
            continue
        if nonweb and not dev["non_web_services"]:
            continue
        if q:
            hay = " ".join([dev["host"], dev["ip"] or "", dev["title"] or "", dev["product"] or "",
                            " ".join(s["service"] for s in dev["services"])]).lower()
            if q not in hay:
                continue
        out.append(dev)
    return jsonify({"run_id": run["id"], "devices": out, "total": data["total"],
                    "kinds": data["kinds"], "kind_labels": kind_labels(),
                    "port_data": data["port_data"]})


@api.get("/graph/map")
def graph_map():
    """Hosts, IP addresses, and shared certificates as one connected map.

    Edges come from data the scan already stored: a host resolving to an IP,
    a CNAME to another name, an IP's reverse-DNS name, and a certificate
    presented by two or more hosts. Nothing here touches the network."""
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    rid = run["id"]
    try:
        limit = min(_whole(request.args.get("limit"), "limit", _MAP_DEFAULT_NODES), 1000)
    except FilterError as exc:
        return jsonify({"error": str(exc)}), 400
    limit = max(10, min(limit, _MAP_MAX_NODES))

    hosts: dict[str, dict[str, Any]] = {}
    for row in conn.execute(
            "SELECT host, host_ip, cname_final, risk_score, worst_severity "
            "FROM endpoints WHERE run_id = ?", (rid,)):
        name = (row["host"] or "").strip().lower()
        if not name:
            continue
        info = hosts.setdefault(name, {"risk": 0, "severity": None, "endpoints": 0,
                                       "ips": set(), "cnames": set()})
        info["endpoints"] += 1
        info["risk"] = max(info["risk"], row["risk_score"] or 0)
        info["severity"] = _worse_severity(info["severity"], row["worst_severity"])
        if row["host_ip"]:
            info["ips"].add(row["host_ip"].strip())
        cname = (row["cname_final"] or "").strip().lower().rstrip(".")
        if cname and cname != name:
            info["cnames"].add(cname)

    ptr = {r["ip"]: r["ptr_primary"] for r in conn.execute(
        "SELECT ip, ptr_primary FROM ip_addresses WHERE run_id = ? "
        "AND ptr_primary IS NOT NULL AND ptr_primary != ''", (rid,))}

    cert_hosts: dict[str, dict[str, Any]] = {}
    for row in conn.execute(
            "SELECT o.cert_sha256, o.host, c.subject_cn FROM cert_observations o "
            "JOIN certificates c ON c.cert_sha256 = o.cert_sha256 AND c.run_id = o.run_id "
            "WHERE o.run_id = ?", (rid,)):
        entry = cert_hosts.setdefault(row["cert_sha256"],
                                      {"cn": row["subject_cn"], "hosts": set()})
        entry["hosts"].add((row["host"] or "").strip().lower())

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []

    def node(kind: str, key: str, **attrs: Any) -> str:
        nid = f"{kind}:{key}"
        if nid not in nodes:
            nodes[nid] = {"id": nid, "kind": kind, "key": key,
                          "label": attrs.pop("label", key), **attrs}
        return nid

    def host_node_id(name: str) -> str:
        kind = "ip" if _looks_like_ip(name) else "host"
        return node(kind, name, in_scope=name in hosts)

    for name, info in hosts.items():
        this = host_node_id(name)
        nodes[this].update(risk=info["risk"], severity=info["severity"],
                           endpoints=info["endpoints"])
        for ip in sorted(info["ips"]):
            target = node("ip", ip, ptr=ptr.get(ip), in_scope=ip in hosts)
            if target != this:
                edges.append({"source": this, "target": target, "rel": "resolves_to"})
        for cname in sorted(info["cnames"]):
            target = host_node_id(cname)
            edges.append({"source": this, "target": target, "rel": "cname"})

    for ip, name in ptr.items():
        if ip in hosts or f"ip:{ip}" in nodes:
            target = host_node_id(name.strip().lower().rstrip("."))
            edges.append({"source": f"ip:{ip}", "target": target, "rel": "reverse_dns"})

    for sha, entry in cert_hosts.items():
        members = [h for h in entry["hosts"] if h in hosts or f"ip:{h}" in nodes]
        if len(members) < 2:
            continue
        cert = node("cert", sha, label=(entry["cn"] or sha[:12]), hosts=len(members))
        for name in members:
            member = f"host:{name}" if f"host:{name}" in nodes else f"ip:{name}"
            edges.append({"source": cert, "target": member, "rel": "shares_cert"})

    # Keep the most important nodes: in-scope hosts first, then by risk.
    total = len(nodes)
    # Device type on each host node. With devices_only=1, only devices stay, and the edges between them.
    from eaglescope.devices import build_devices
    dev_by_host = {d["host"]: d for d in build_devices(conn, rid)["devices"]}
    for n in nodes.values():
        if n["kind"] == "host" and n["key"] in dev_by_host:
            n["device"] = dev_by_host[n["key"]]["kind"]
    if (request.args.get("devices_only") or "") in ("1", "true", "yes"):
        keep_hosts = {nid for nid, n in nodes.items() if n["kind"] == "host" and n.get("device")
                      and n["device"] != "web"}
        keep_ips = {e["target"] for e in edges if e["source"] in keep_hosts} | \
                   {e["source"] for e in edges if e["target"] in keep_hosts}
        keep = keep_hosts | {nid for nid in keep_ips if nid in nodes}
        nodes = {k: v for k, v in nodes.items() if k in keep}
        edges = [e for e in edges if e["source"] in keep and e["target"] in keep]
    if total > limit:
        def importance(item: dict[str, Any]) -> tuple:
            return (not item.get("in_scope", False), -(item.get("risk") or 0),
                    item["id"])
        kept = {n["id"] for n in sorted(nodes.values(), key=importance)[:limit]}
        nodes = {k: v for k, v in nodes.items() if k in kept}
        edges = [e for e in edges if e["source"] in kept and e["target"] in kept]

    degree: dict[str, int] = dict.fromkeys(nodes, 0)
    for edge in edges:
        degree[edge["source"]] += 1
        degree[edge["target"]] += 1
    for nid, value in degree.items():
        nodes[nid]["degree"] = value

    return jsonify({
        "run": _row_to_dict(run),
        "nodes": list(nodes.values()),
        "edges": edges,
        "total_nodes": total,
        "limit": limit,
        "truncated": total > limit,
    })


@api.get("/graph/<kind>/<path:key>")
def graph_node(kind: str, key: str):
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404
    rid = run["id"]
    edges: list[dict] = []
    node: dict[str, Any] = {"kind": kind, "key": key, "label": key, "attrs": {}}

    if kind == "ip":
        row = conn.execute(
            "SELECT * FROM ip_addresses WHERE run_id = ? AND ip = ?",
            (rid, key)).fetchone()
        node["attrs"] = dict(row) if row else {}
        for r in conn.execute(
                "SELECT DISTINCT name, record_type FROM dns_records "
                "WHERE run_id = ? AND value = ? LIMIT ?", (rid, key, _GRAPH_LIMIT)):
            edges.append({"rel": "resolved_from", "kind": "host", "key": r["name"],
                         "label": r["name"], "note": r["record_type"]})
        if row and row["cidr"]:
            edges.append({"rel": "in_range", "kind": "cidr", "key": row["cidr"],
                         "label": row["cidr"]})
        for r in conn.execute(
                "SELECT DISTINCT c.cert_sha256, c.subject_cn FROM certificates c "
                "JOIN cert_observations o ON o.cert_sha256 = c.cert_sha256 "
                "AND o.run_id = c.run_id WHERE c.run_id = ? AND o.ip = ? LIMIT ?",
                (rid, key, _GRAPH_LIMIT)):
            edges.append({"rel": "presents_cert", "kind": "cert",
                         "key": r["cert_sha256"], "label": r["subject_cn"] or r["cert_sha256"]})

    elif kind == "cidr":
        row = conn.execute(
            "SELECT * FROM cidr_blocks WHERE run_id = ? AND cidr = ?",
            (rid, key)).fetchone()
        node["attrs"] = dict(row) if row else {}
        if row:
            for r in conn.execute(
                    "SELECT ip FROM ip_addresses WHERE run_id = ? "
                    "AND ip_sort_key BETWEEN ? AND ? LIMIT ?",
                    (rid, row["ip_start_key"], row["ip_end_key"], _GRAPH_LIMIT)):
                edges.append({"rel": "contains", "kind": "ip", "key": r["ip"],
                             "label": r["ip"]})

    elif kind == "cert":
        row = conn.execute(
            "SELECT * FROM certificates WHERE run_id = ? AND cert_sha256 = ?",
            (rid, key)).fetchone()
        node["attrs"] = dict(row) if row else {}
        node["label"] = (row["subject_cn"] if row else "") or key
        for r in conn.execute(
                "SELECT name FROM cert_names WHERE run_id = ? AND cert_sha256 = ? "
                "LIMIT ?", (rid, key, _GRAPH_LIMIT)):
            edges.append({"rel": "covers_name", "kind": "host", "key": r["name"],
                         "label": r["name"]})
        for r in conn.execute(
                "SELECT DISTINCT ip FROM cert_observations WHERE run_id = ? "
                "AND cert_sha256 = ? LIMIT ?", (rid, key, _GRAPH_LIMIT)):
            if r["ip"]:
                edges.append({"rel": "presented_by", "kind": "ip", "key": r["ip"],
                             "label": r["ip"]})

    elif kind == "host":
        for r in conn.execute(
                "SELECT record_type, value FROM dns_records "
                "WHERE run_id = ? AND name = ? LIMIT ?", (rid, key, _GRAPH_LIMIT)):
            if r["record_type"] in ("A", "AAAA"):
                edges.append({"rel": "resolves_to", "kind": "ip", "key": r["value"],
                             "label": r["value"], "note": r["record_type"]})
        for r in conn.execute(
                "SELECT DISTINCT c.cert_sha256, c.subject_cn FROM cert_names n "
                "JOIN certificates c ON c.cert_sha256 = n.cert_sha256 "
                "AND c.run_id = n.run_id WHERE n.run_id = ? AND n.name = ? LIMIT ?",
                (rid, key, _GRAPH_LIMIT)):
            edges.append({"rel": "presents_cert", "kind": "cert",
                         "key": r["cert_sha256"], "label": r["subject_cn"] or r["cert_sha256"]})
    else:
        return jsonify({"error": f"unknown graph node kind: {kind!r}"}), 400

    truncated = len(edges) >= _GRAPH_LIMIT
    return jsonify({"node": node, "edges": edges[:_GRAPH_LIMIT],
                    "truncated": truncated, "run": _row_to_dict(run)})


# ── Phase 5: inventories, saved views, exports ──────────────────────────────

_INVENTORY_KINDS = ("technology", "infrastructure", "auth", "takeover")


@api.get("/inventory/<kind>")
def inventory(kind: str):
    from eaglescope.analytics import inventory as inv

    if kind not in _INVENTORY_KINDS:
        return jsonify({"error": f"unknown inventory {kind!r}",
                        "available": list(_INVENTORY_KINDS)}), 404

    conn = get_db()
    cfg = get_config()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    ruleset = _ruleset()
    if kind == "technology":
        payload = inv.technology(conn, run["id"], ruleset.lifecycle)
    elif kind == "infrastructure":
        payload = inv.infrastructure(conn, run["id"])
    elif kind == "auth":
        payload = inv.auth_surfaces(conn, run["id"])
    else:
        payload = inv.takeover(conn, run["id"], ruleset.takeover)

    payload["run"] = _row_to_dict(run)
    payload["kind"] = kind
    if kind == "infrastructure":
        payload["ownership_configured"] = cfg.has_ownership
        payload["ownership_note"] = cfg.ownership_note
    return jsonify(payload)


@api.get("/ownership")
def ownership():
    """Ownership state, so the UI can say plainly when no register exists."""
    cfg = get_config()
    conn = get_db()
    run = resolve_run(conn, request.args.get("run"), request.args.get("project"))

    by_unit = []
    if run and cfg.has_ownership:
        by_unit = [
            dict(r) for r in conn.execute(
                """SELECT COALESCE(NULLIF(business_unit,''),'Unassigned') AS unit,
                          COALESCE(NULLIF(owner,''),'Unassigned') AS owner,
                          COALESCE(NULLIF(criticality,''),'unset') AS criticality,
                          COUNT(*) AS hosts,
                          SUM(CASE WHEN risk_band IN ('critical','high')
                                   THEN 1 ELSE 0 END) AS needs_attention
                     FROM host_rollup WHERE run_id = ?
                    GROUP BY unit, owner, criticality
                    ORDER BY needs_attention DESC, hosts DESC""",
                (run["id"],))
        ]

    return jsonify({
        "configured": cfg.has_ownership,
        "note": cfg.ownership_note,
        "tiers": cfg.ownership.get("tiers") or {},
        "by_unit": by_unit,
    })


# ── Saved views ─────────────────────────────────────────────────────────────

@api.get("/views")
def list_views():
    conn = get_db()
    project = request.args.get("project")
    sql = ("SELECT v.*, p.slug AS project_slug FROM saved_views v "
           "LEFT JOIN projects p ON p.id = v.project_id")
    params: list = []
    if project:
        sql += " WHERE p.slug = ? OR v.project_id IS NULL"
        params.append(project)
    sql += " ORDER BY v.use_count DESC, v.name"

    rows = []
    for row in conn.execute(sql, params):
        record = dict(row)
        try:
            record["state"] = json.loads(record.pop("state_json") or "{}")
        except json.JSONDecodeError:
            record["state"] = {}
        rows.append(record)

    catalog = get_catalog()
    return jsonify({"views": rows, "builtin": catalog.filter_presets})


@api.post("/views")
def save_view():
    from eaglescope.ingest.store import now_iso

    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    if not name:
        return jsonify({"error": "a name is required"}), 400
    if len(name) > 80:
        return jsonify({"error": "name is too long (80 characters maximum)"}), 400

    conn = get_db()
    project_id = None
    if body.get("project"):
        row = conn.execute("SELECT id FROM projects WHERE slug = ?",
                           (body["project"],)).fetchone()
        project_id = row["id"] if row else None

    state = body.get("state") or {}
    # The state is replayed into the query layer, so column names must be
    # validated now rather than trusted at read time.
    catalog = get_catalog()
    for column in (state.get("filters") or {}):
        if column not in catalog:
            return jsonify({"error": f"unknown column in filters: {column}"}), 400
    for column in (state.get("columns") or []):
        if column not in catalog:
            return jsonify({"error": f"unknown column: {column}"}), 400

    conn.execute(
        """INSERT INTO saved_views
             (project_id, name, description, view, state_json, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?)
           ON CONFLICT(project_id, view, name) DO UPDATE SET
             state_json = excluded.state_json,
             description = excluded.description,
             updated_at = excluded.updated_at""",
        (project_id, name, body.get("description"),
         body.get("view", "endpoints"), json.dumps(state), now_iso(), now_iso()),
    )
    conn.commit()
    return jsonify({"ok": True, "name": name}), 201


@api.delete("/views/<int:view_id>")
def delete_view(view_id: int):
    conn = get_db()
    row = conn.execute("SELECT id FROM saved_views WHERE id = ?",
                       (view_id,)).fetchone()
    if row is None:
        return jsonify({"error": "view not found"}), 404
    conn.execute("DELETE FROM saved_views WHERE id = ?", (view_id,))
    conn.commit()
    return jsonify({"ok": True})


@api.post("/views/<int:view_id>/used")
def touch_view(view_id: int):
    conn = get_db()
    conn.execute("UPDATE saved_views SET use_count = use_count + 1 WHERE id = ?",
                 (view_id,))
    conn.commit()
    return jsonify({"ok": True})


# ── Workbook export ─────────────────────────────────────────────────────────

@api.route("/export/workbook", methods=["GET", "POST"])
def export_workbook():
    """Multi-sheet XLSX of the current run.

    Honours the active filter for the endpoints sheet, so an export matches what
    the operator is looking at rather than dumping everything.
    """
    import io

    from eaglescope.analytics import inventory as inv
    from eaglescope.export.redact import Redactor
    from eaglescope.export.xlsx import write_workbook

    conn, catalog = get_db(), get_catalog()
    args = _query_args()
    run = resolve_run(conn, args["run"], args["project"])
    if not run:
        return jsonify({"error": "no runs ingested yet"}), 404

    redactor = Redactor() if request.args.get("redact") in ("1", "true") else None
    ruleset = _ruleset()

    columns = [c for c in (args["columns"] or catalog.default_visible())
               if c in catalog]
    grid = facets.query_endpoints(
        conn, run["id"], catalog, filters=args["filters"], search=args["search"],
        sort=args["sort"], columns=columns, full=True,
    )
    endpoint_rows = [
        {c: (", ".join(str(x) for x in r[c]) if isinstance(r.get(c), list)
             else r.get(c)) for c in columns}
        for r in grid["rows"]
    ]

    findings_rows = []
    for row in conn.execute(
        "SELECT severity, confidence, rule_id, asset_key, title, status, "
        "detail_json FROM findings WHERE project_id = ? ORDER BY severity",
        (run["project_id"],)
    ):
        record = dict(row)
        try:
            detail = json.loads(record.pop("detail_json") or "{}")
        except json.JSONDecodeError:
            detail = {}
        record["endpoints"] = detail.get("endpoint_count", 0)
        record["score"] = detail.get("max_score", 0)
        record["why"] = detail.get("why", "")
        record["remediation"] = detail.get("remediation", "")
        findings_rows.append(record)

    tech = inv.technology(conn, run["id"], ruleset.lifecycle)
    infra = inv.infrastructure(conn, run["id"], ip_limit=500)
    auth = inv.auth_surfaces(conn, run["id"])
    over = inv.takeover(conn, run["id"], ruleset.takeover)

    sheets: list[tuple[str, list[str], list[dict]]] = [
        ("Endpoints", columns, endpoint_rows),
        ("Findings", ["severity", "confidence", "rule_id", "asset_key", "title",
                      "endpoints", "score", "status", "why", "remediation"],
         findings_rows),
        ("Technology", ["name", "hosts", "version_count", "versions"],
         [{**t, "versions": ", ".join(t["versions"])} for t in tech["tech"]]),
        ("End of life", ["name", "eol_date", "years_past_eol", "severity", "hosts"],
         tech["eol"]),
        ("Addresses", ["ip", "family", "hosts", "providers", "cdn"],
         [{**a, "providers": ", ".join(a["providers"]),
           "cdn": ", ".join(a["cdn"])} for a in infra["addresses"]]),
        ("Ports", ["port", "total", "real", "serving", "aliases", "artefacts"],
         infra["port_rows"]),
        ("Auth surfaces", ["endpoint_key", "type", "federated", "over_http",
                           "no_waf", "risk_band", "env", "title"],
         [e for g in auth["groups"] for e in g["endpoints"]]),
        ("Takeover candidates", ["host", "grade", "provider", "confidence",
                                 "cname_final", "status_code", "origin_health"],
         over["candidates"]),
    ]

    if redactor:
        sheets = [
            (name, cols, [redactor.row(r) for r in rows])
            for name, cols, rows in sheets
        ]
        sheets.append(("Redaction notice", ["note"], [{"note": redactor.note()}]))

    buffer = io.BytesIO()
    write_workbook(buffer, sheets, title=f"eaglescope — {run['run_key']}")
    buffer.seek(0)

    suffix = "-redacted" if redactor else ""
    return Response(
        buffer.getvalue(),
        mimetype="application/vnd.openxmlformats-officedocument."
                 "spreadsheetml.sheet",
        headers={"Content-Disposition":
                 f'attachment; filename="{run["run_key"]}{suffix}.xlsx"'},
    )


# ── Verify with Nuclei (phase 1): agreements, templates, runs ───────────────
#
# Every verify action needs a project agreement in force that covers the
# templates and endpoints. Signing and revoking are admin-only, and signing
# needs a fresh authenticator code. See eaglescope/verify/ and the plan.

def _verify_refuse(status: int, message: str, **extra):
    return jsonify({"error": message, **extra}), status


def _project_or_404(conn, slug: str):
    return conn.execute("SELECT * FROM projects WHERE slug = ?", (slug or "",)).fetchone()
















# ── Security scans: QuickScan ─────────────────────────────────────────────

SCAN_ROLES = ("admin", "operator")


def _scan_project(conn, slug: str | None):
    if slug:
        return _project_or_404(conn, slug)
    row = conn.execute("SELECT * FROM projects ORDER BY id LIMIT 1").fetchone()
    return row


def _top_domains(conn, project_id: int) -> list[dict]:
    """Registrable domains (example.com, not www.example.com) of the project's latest run."""
    run = conn.execute(
        "SELECT id FROM runs WHERE project_id = ? AND duplicate_of IS NULL "
        "ORDER BY COALESCE(started_at, '') DESC, id DESC LIMIT 1", (project_id,)).fetchone()
    if run is None:
        return []
    return [dict(r) for r in conn.execute(
        "SELECT registrable_domain AS domain, COUNT(*) AS endpoints FROM endpoints "
        "WHERE run_id = ? AND registrable_domain IS NOT NULL AND registrable_domain != '' "
        "GROUP BY registrable_domain ORDER BY endpoints DESC, domain", (run["id"],))]




def _confirm_password(conn, principal, password: str):
    """The admin types their password again before an export or import. None when it matches."""
    user = accounts.user_by_id(conn, principal["user_id"])
    if user is None or not accounts.verify_password(password or "", user["password_hash"]):
        return _verify_refuse(403, "the password is not right")
    return None


@api.post("/backup/export")
def backup_export():
    """The whole installation as one zip. It holds password hashes, MFA secrets and API tokens:
    the admin must type their password, and the export is recorded in the audit log."""
    import tempfile

    from eaglescope import backup

    refused = _admin_or_refuse()
    if refused:
        return refused
    principal = _actor()
    conn = get_db()
    body = request.get_json(silent=True) or {}
    refused = _confirm_password(conn, principal, str(body.get("password", "")))
    if refused:
        return refused
    cfg = get_config()
    exports = Path(cfg.data_dir) / backup.EXPORT_FOLDER
    exports.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    out = Path(tempfile.mkstemp(prefix="export-", suffix=".zip", dir=exports)[1])
    try:
        manifest = backup.export_to(Path(cfg.data_dir), cfg.db_path, out)
    except backup.BackupError as exc:
        out.unlink(missing_ok=True)
        return jsonify({"error": str(exc)}), exc.status
    accounts.audit(conn, "backup.export", "ok", username=principal["username"],
                   detail=f"{len(manifest['files'])} files, schema {manifest['schema_version']}", source="api")
    response = send_file(out, as_attachment=True, download_name=f"eaglescope-export-{stamp}.zip",
                         mimetype="application/zip")

    @response.call_on_close
    def _cleanup():
        out.unlink(missing_ok=True)
    return response


@api.post("/backup/import")
def backup_import():
    """Replace the installation's data with an export. Refused while anything is running. The current
    data is saved first to exports/pre-import-*.zip, so the import can be undone."""
    from eaglescope import backup, edition

    refused = _admin_or_refuse()
    if refused:
        return refused
    principal = _actor()
    conn = get_db()
    password = str(request.form.get("password", ""))
    if request.form.get("confirm", "") != "IMPORT":
        return jsonify({"error": "type IMPORT to confirm. The current data is replaced."}), 400
    refused = _confirm_password(conn, principal, password)
    if refused:
        return refused
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return jsonify({"error": "choose an export file to import"}), 400
    with _SCANS_LOCK:
        if any(job["state"] == "running" for job in _SCANS.values()):
            return jsonify({"error": "a scan is running. Wait for it to finish, then import."}), 409
    busy = False
    if edition.IS_PRO:
        from eaglescope.pro import scheduler

        busy = scheduler.any_running()
    if busy:
        return jsonify({"error": "a scheduled scan is running. Wait for it to finish, then import."}), 409
    cfg = get_config()
    exports = Path(cfg.data_dir) / backup.EXPORT_FOLDER
    exports.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    incoming = exports / f"incoming-{stamp}.zip"
    upload.save(incoming)
    try:
        manifest = backup.apply(Path(cfg.data_dir), cfg.db_path, incoming)
    except backup.BackupError as exc:
        return jsonify({"error": str(exc)}), exc.status
    finally:
        incoming.unlink(missing_ok=True)
    # The imported database replaced the one this request used, so the audit entry goes into the new one.
    accounts.audit(get_db(), "backup.import", "ok", username=principal["username"],
                   detail=f"{len(manifest['files'])} files, schema {manifest['schema_version']}", source="api")
    return jsonify({"imported": True, "files": len(manifest["files"]),
                    "created_at": manifest.get("created_at"),
                    "message": "Imported. Sign in again. The state before the import is in exports/pre-import-*.zip."})










def _scan_row(row) -> dict:
    return {k: row[k] for k in row.keys()}








def _scan_summary(conn, row, reports_dir: Path) -> dict:
    """A finished scan's summary. Scans from before the summary was stored get it from their
    report file, once, and keep it."""
    summary = {k: row[k] for k in ("open_ports", "alerts_high", "alerts_medium", "alerts_low", "alerts_info")}
    if summary["open_ports"] is None and row["report_file"]:
        path = reports_dir / row["report_file"]
        if path.exists():
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                report = {}
            by_risk = report.get("summary", {}).get("web_alerts_by_risk", {})
            summary = {"open_ports": report.get("summary", {}).get("open_ports", 0),
                       "alerts_high": by_risk.get("High", 0), "alerts_medium": by_risk.get("Medium", 0),
                       "alerts_low": by_risk.get("Low", 0), "alerts_info": by_risk.get("Informational", 0)}
            conn.execute("UPDATE security_scans SET open_ports = ?, alerts_high = ?, alerts_medium = ?,"
                         " alerts_low = ?, alerts_info = ? WHERE id = ?",
                         (summary["open_ports"], summary["alerts_high"], summary["alerts_medium"],
                          summary["alerts_low"], summary["alerts_info"], row["id"]))
            conn.commit()
    return summary


def _worst_risk(summary: dict) -> str:
    if summary.get("alerts_high"):
        return "high"
    if summary.get("alerts_medium"):
        return "medium"
    if summary.get("alerts_low"):
        return "low"
    if summary.get("alerts_info"):
        return "info"
    return "clean"














def _template_summary(row) -> dict:
    return {"id": row["id"], "name": row["name"], "severity": row["severity"],
            "tags": [t for t in (row["tags"] or "").split(",") if t], "sha256": row["sha256"],
            "source": row["source"], "archived": bool(row["archived_at"]),
            "updated_at": row["updated_at"]}






















def _run_json(row) -> dict:
    return {"id": row["id"], "project_id": row["project_id"], "state": row["state"],
            "started_by": row["started_by"], "started_at": row["started_at"],
            "finished_at": row["finished_at"], "endpoints": row["endpoint_count"],
            "templates": json.loads(row["template_ids"]), "total": row["total"],
            "done": row["done"], "rate": row["rate"], "concurrency": row["concurrency"],
            "nuclei_version": row["nuclei_version"], "error": row["error"],
            "cancel_requested": bool(row["cancel_requested"]),
            "agreement_id": row["agreement_id"]}












# ── Notifications, per project (admins change them; anyone signed in reads them) ──

def _notify_project(conn, slug: str):
    project = _project_or_404(conn, slug)
    if project is None:
        return None, (jsonify({"error": "no such project"}), 404)
    return project, None


def _notify_admin_only():
    if _actor()["role"] != "admin":
        return jsonify({"error": "only an admin can change notifications"}), 403
    return None


def _notify_refusal(exc):
    return jsonify({"error": str(exc)}), 400


@api.get("/projects/<slug>/notify")
def notify_get(slug: str):
    from eaglescope.notify import config as notify_config

    conn = get_db()
    project, refusal = _notify_project(conn, slug)
    if refusal:
        return refusal
    body = notify_config.settings_for(conn, project["id"])
    body["recent"] = [dict(r) for r in conn.execute(
        "SELECT target, trigger, severity, summary, status, error, sent_at FROM notifications"
        " WHERE project_id = ? ORDER BY id DESC LIMIT 25", (project["id"],))]
    return jsonify(body)


@api.put("/projects/<slug>/notify")
def notify_save(slug: str):
    from eaglescope.notify import config as notify_config

    if (refusal := _notify_admin_only()) is not None:
        return refusal
    conn = get_db()
    project, refusal = _notify_project(conn, slug)
    if refusal:
        return refusal
    body = request.get_json(silent=True) or {}
    try:
        notify_config.save_settings(conn, project["id"], enabled=bool(body.get("enabled")),
                                    triggers=body.get("triggers") or {})
    except notify_config.NotifyError as exc:
        return _notify_refusal(exc)
    accounts.audit(conn, "notify.settings", "ok", username=_actor()["username"],
                   object=slug, detail="enabled" if body.get("enabled") else "disabled",
                   source="api")
    return jsonify(notify_config.settings_for(conn, project["id"]))


@api.post("/projects/<slug>/notify/targets")
def notify_target_add(slug: str):
    from eaglescope.notify import config as notify_config

    if (refusal := _notify_admin_only()) is not None:
        return refusal
    conn = get_db()
    project, refusal = _notify_project(conn, slug)
    if refusal:
        return refusal
    body = request.get_json(silent=True) or {}
    try:
        new_id = notify_config.add_target(
            conn, project["id"], kind=str(body.get("kind", "")), name=str(body.get("name", "")),
            url=str(body.get("url", "")), extra=body.get("extra"),
            redact=bool(body.get("redact")))
    except notify_config.NotifyError as exc:
        return _notify_refusal(exc)
    # The audit line names the kind and the target, never the URL: the URL is a secret.
    accounts.audit(conn, "notify.target.add", "ok", username=_actor()["username"],
                   object=slug, detail=f"{body.get('kind')} {str(body.get('name', ''))[:64]}",
                   source="api")
    return jsonify({"id": new_id}), 201


@api.patch("/projects/<slug>/notify/targets/<int:target_id>")
def notify_target_update(slug: str, target_id: int):
    from eaglescope.notify import config as notify_config

    if (refusal := _notify_admin_only()) is not None:
        return refusal
    conn = get_db()
    project, refusal = _notify_project(conn, slug)
    if refusal:
        return refusal
    body = request.get_json(silent=True) or {}
    try:
        notify_config.update_target(
            conn, project["id"], target_id,
            enabled=bool(body["enabled"]) if "enabled" in body else None,
            redact=bool(body["redact"]) if "redact" in body else None)
    except notify_config.NotifyError as exc:
        return _notify_refusal(exc)
    return jsonify({"ok": True})


@api.delete("/projects/<slug>/notify/targets/<int:target_id>")
def notify_target_remove(slug: str, target_id: int):
    from eaglescope.notify import config as notify_config

    if (refusal := _notify_admin_only()) is not None:
        return refusal
    conn = get_db()
    project, refusal = _notify_project(conn, slug)
    if refusal:
        return refusal
    try:
        notify_config.remove_target(conn, project["id"], target_id)
    except notify_config.NotifyError as exc:
        return _notify_refusal(exc)
    accounts.audit(conn, "notify.target.remove", "ok", username=_actor()["username"],
                   object=slug, detail=f"target {target_id}", source="api")
    return jsonify({"ok": True})


@api.post("/projects/<slug>/notify/targets/<int:target_id>/test")
def notify_target_test(slug: str, target_id: int):
    """Post one test message to this target. Not written to the ledger, so it does not
    use up an alert."""
    from eaglescope.notify import alerts as notify_alerts
    from eaglescope.notify import config as notify_config
    from eaglescope.notify import dispatch as notify_dispatch
    from eaglescope.notify import sinks as notify_sinks

    if (refusal := _notify_admin_only()) is not None:
        return refusal
    conn = get_db()
    project, refusal = _notify_project(conn, slug)
    if refusal:
        return refusal
    try:
        notify_config._target(conn, project["id"], target_id)
    except notify_config.NotifyError as exc:
        return _notify_refusal(exc)
    cfg = notify_config.project_config(conn, project["id"])
    target = next(t for t in cfg["targets"] if t["id"] == target_id)
    alert = notify_alerts.Alert(
        project=project["name"] or project["slug"], run_key="test", run_id=0,
        project_id=project["id"], is_baseline=False,
        items=[notify_alerts.AlertItem(
            trigger="test", dedup_key=f"test:{uuid.uuid4().hex}", severity="info",
            headline="Test message: notifications for this project reach this channel.",
            detail="Sent from the web app. Nothing was scanned.")])
    ok, message = notify_sinks.deliver(
        alert, target, cfg, data_dir=get_config().data_dir,
        known_hosts=notify_dispatch.known_hosts(conn, project["id"]))
    return jsonify({"ok": ok, "message": message})


@api.get("/projects/<slug>/notify/preview")
def notify_preview(slug: str):
    """What the latest run would send right now. Nothing is sent or recorded."""
    from eaglescope.notify import dispatch as notify_dispatch

    conn = get_db()
    project, refusal = _notify_project(conn, slug)
    if refusal:
        return refusal
    run = conn.execute(
        "SELECT * FROM runs WHERE project_id = ? AND COALESCE(duplicate_of, 0) = 0"
        " ORDER BY id DESC LIMIT 1", (project["id"],)).fetchone()
    if run is None:
        return jsonify({"enabled": False, "items": [], "note": "no runs yet"})
    from eaglescope.scoring.rules import load_ruleset

    cfg, alert = notify_dispatch.run_alert(
        conn, run, takeover_cfg=load_ruleset(get_config().config_dir).takeover)
    return jsonify({"enabled": cfg["enabled"], **alert.as_dict()})


# ── AI drafting for Verify templates (optional; admins set it up) ──















# ── agreement drafts, signing links, amendments, and the printable agreement ──

def _admin_or_refuse():
    if _actor()["role"] != "admin":
        return _verify_refuse(403, "only an admin can do that")
    return None




def _sign_error(exc):
    return jsonify({"error": str(exc), **exc.extra}), exc.status




























# Public: the customer signs with a link and a password. No account, no session.
# The server lets /api/sign/ through without one; these two routes are the only ones there.





# ── disabled domains and addresses ──────────────────────────────────────────
# A disabled name gets no traffic: no scan, schedule, re-check or Nuclei run. Its
# stored results stay as history. Enabling it again is a delete, and the audit log
# keeps the record of both.

@api.get("/projects/<slug>/disabled")
def disabled_list(slug: str):

    conn = get_db()
    project = _project_or_404(conn, slug)
    if project is None:
        return jsonify({"error": "no such project"}), 404
    rows = conn.execute("SELECT value, disabled_at, disabled_by FROM disabled_targets"
                        " WHERE project_id = ? ORDER BY value", (project["id"],)).fetchall()
    return jsonify({"disabled": [dict(r) for r in rows]})


@api.post("/projects/<slug>/disabled")
def disabled_add(slug: str):
    from eaglescope.scan import disabled as disabled_names

    principal = _actor()
    if accounts.ROLE_RANK[principal["role"]] < accounts.ROLE_RANK["operator"]:
        return _verify_refuse(403, "your role cannot disable domains")
    conn = get_db()
    project = _project_or_404(conn, slug)
    if project is None:
        return _verify_refuse(404, "no such project")
    values = (request.get_json(silent=True) or {}).get("values") or []
    if not isinstance(values, list) or not values:
        return _verify_refuse(400, "give the domains or addresses to disable")
    if len(values) > disabled_names.MAX_VALUES:
        return _verify_refuse(400, f"at most {disabled_names.MAX_VALUES} at a time")
    added, invalid = [], []
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    for raw in values:
        try:
            value = disabled_names.normalise(str(raw))
        except disabled_names.DisabledError as exc:
            invalid.append({"value": str(raw), "reason": str(exc)})
            continue
        cur = conn.execute("INSERT OR IGNORE INTO disabled_targets (project_id, value, disabled_at, disabled_by)"
                           " VALUES (?, ?, ?, ?)", (project["id"], value, now, principal["username"]))
        if cur.rowcount:
            added.append(value)
    conn.commit()
    if added:
        accounts.audit(conn, "target.disable", "ok", username=principal["username"], object=slug,
                       detail=", ".join(added)[:400], source="api")
    return jsonify({"added": added, "invalid": invalid}), 201


@api.delete("/projects/<slug>/disabled/<path:value>")
def disabled_enable(slug: str, value: str):
    from eaglescope.scan import disabled as disabled_names

    principal = _actor()
    if accounts.ROLE_RANK[principal["role"]] < accounts.ROLE_RANK["operator"]:
        return _verify_refuse(403, "your role cannot enable domains")
    conn = get_db()
    project = _project_or_404(conn, slug)
    if project is None:
        return _verify_refuse(404, "no such project")
    try:
        name = disabled_names.normalise(value)
    except disabled_names.DisabledError as exc:
        return _verify_refuse(400, str(exc))
    cur = conn.execute("DELETE FROM disabled_targets WHERE project_id = ? AND value = ?",
                       (project["id"], name))
    conn.commit()
    if cur.rowcount == 0:
        return _verify_refuse(404, f"{name} is not disabled")
    accounts.audit(conn, "target.enable", "ok", username=principal["username"], object=slug,
                   detail=name, source="api")
    return jsonify({"ok": True})


@api.post("/projects/<slug>/disabled/enable")
def disabled_enable_many(slug: str):
    """Enable several disabled names at once. Names that are not disabled are reported, not failed."""
    from eaglescope.scan import disabled as disabled_names

    principal = _actor()
    if accounts.ROLE_RANK[principal["role"]] < accounts.ROLE_RANK["operator"]:
        return _verify_refuse(403, "your role cannot enable domains")
    conn = get_db()
    project = _project_or_404(conn, slug)
    if project is None:
        return _verify_refuse(404, "no such project")
    values = (request.get_json(silent=True) or {}).get("values") or []
    if not isinstance(values, list) or not values:
        return _verify_refuse(400, "give the domains or addresses to enable")
    if len(values) > disabled_names.MAX_VALUES:
        return _verify_refuse(400, f"at most {disabled_names.MAX_VALUES} at a time")
    enabled, missing = [], []
    for raw in dict.fromkeys(str(v) for v in values):
        try:
            name = disabled_names.normalise(raw)
        except disabled_names.DisabledError:
            missing.append(raw)
            continue
        cur = conn.execute("DELETE FROM disabled_targets WHERE project_id = ? AND value = ?",
                           (project["id"], name))
        (enabled if cur.rowcount else missing).append(name if cur.rowcount else raw)
    conn.commit()
    if enabled:
        accounts.audit(conn, "target.enable", "ok", username=principal["username"], object=slug,
                       detail=", ".join(enabled)[:400], source="api")
    return jsonify({"enabled": enabled, "missing": missing})


@api.post("/scan/import")
def scan_import():
    """Read scan targets from an uploaded .txt, .csv or .xlsx. Nothing is scanned here:
    the caller puts the targets in the scan form and starts the scan itself."""
    from eaglescope.scan import disabled as disabled_names
    from eaglescope.scan import importer

    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return jsonify({"error": "choose a .txt, .csv or .xlsx file"}), 400
    project = str(request.form.get("project") or "").strip()
    disabled = disabled_names.load_for_slug(get_db(), project)
    try:
        result = importer.read(upload.filename, upload.stream.read(importer.MAX_BYTES + 1),
                               disabled=disabled)
    except importer.ImportError_ as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)
