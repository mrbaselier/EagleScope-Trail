"""Flask application factory."""

from __future__ import annotations

import hmac
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request, send_from_directory

from eaglescope import accounts
from eaglescope.api._db import close_db, get_db
from eaglescope.api.routes import api
from eaglescope.auth import get_or_create_key
from eaglescope.config import Config, load_config
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate
from eaglescope.query.catalog import Catalog

HERE = Path(__file__).resolve().parent

# Reachable without a session: the SPA shell and its assets, the healthcheck,
# and the three routes that establish a session (status, login, first-run
# setup). Everything else needs a signed-in account or an API token.
_UNGATED_PATHS = ("/", "/healthz", "/api/auth/status", "/api/auth/login", "/api/auth/setup",
                  "/api/edition")
# The customer's signing page and its two API calls: a link and a password, no account.
_UNGATED_PREFIXES = ("/static/", "/sign/", "/api/sign/")
# Signed in, any role, and allowed while a password change is still owed.
_SELF_SERVICE = ("/api/auth/logout", "/api/auth/password")
# Reachable before the disclaimer is accepted: sign-in state, the disclaimer itself, the licence
# status shown with it, and the documents it points to.
_DISCLAIMER_FREE = _SELF_SERVICE + ("/api/auth/status", "/api/disclaimer", "/api/disclaimer/accept",
                                    "/api/license", "/api/docs")
# Admin only. Matched on the whole path segment, so /api/users and /api/users/3.
_ADMIN_PATHS = ("/api/users", "/api/audit", "/api/settings", "/api/license", "/api/backup")
_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _under(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def create_app(cfg: Config | None = None) -> Flask:
    cfg = cfg or load_config()

    app = Flask(
        __name__,
        template_folder=str(HERE / "templates"),
        static_folder=str(HERE / "static"),
        static_url_path="/static",
    )
    app.config["EAGLESCOPE_CONFIG"] = cfg
    app.config["EAGLESCOPE_CATALOG"] = Catalog(cfg)
    app.config["MAX_CONTENT_LENGTH"] = 512 * 1024 * 1024
    app.config["JSON_SORT_KEYS"] = False

    conn = connect(cfg.db_path)
    try:
        migrate(conn)
        # A verify run left "running" by a stopped server can never finish.
        from eaglescope import edition
        if edition.IS_PRO:
            from eaglescope.pro.verify import runner as verify_runner
            verify_runner.recover(conn)
    finally:
        conn.close()

    auth_key, just_created = get_or_create_key(cfg.data_dir)
    app.config["EAGLESCOPE_AUTH_KEY"] = auth_key
    if just_created:
        # The one place this is ever printed. Anyone who can read the
        # container's stdout logs already has whatever access they'd get
        # from this key, so there is no additional exposure in logging it —
        # and no other channel exists to hand it to the person starting the
        # container for the first time.
        print(f"EagleScope setup key (save this; it creates the first admin account, "
              f"then stops working for sign-in): {auth_key}", flush=True)

    @app.before_request
    def _require_login():
        path = request.path
        if path in _UNGATED_PATHS or path.startswith(_UNGATED_PREFIXES):
            return None
        principal = accounts.request_principal(get_db(), request.headers, request.cookies)
        if principal is None:
            return jsonify({"error": "sign in to continue"}), 401
        mutating = request.method in _WRITE_METHODS
        if mutating and principal["kind"] == "session" and not hmac.compare_digest(
                request.headers.get("X-CSRF-Token", ""), principal["csrf"]):
            return jsonify({"error": "missing or invalid security token; reload the page"}), 403
        if principal["must_change"] and path not in _SELF_SERVICE + ("/api/auth/status",):
            return jsonify({"error": "change your password before continuing",
                            "must_change": True}), 403
        if principal["kind"] == "token" and not accounts.scope_allows(principal["scope"], request.method, path):
            accounts.audit(get_db(), "access", "denied", username=principal["username"],
                           object=f"{request.method} {path}", detail=f"token scope {principal['scope']}",
                           source="api")
            return jsonify({"error": f"this token's scope ({principal['scope']}) does not allow that"}), 403
        if path not in _DISCLAIMER_FREE and not path.startswith("/api/docs/"):
            from eaglescope.disclaimer import pending as disclaimer_pending
            if disclaimer_pending(get_db()):
                return jsonify({"error": "accept the disclaimer to continue", "disclaimer": True}), 428
        role = principal["role"]
        if path not in _SELF_SERVICE and mutating and accounts.ROLE_RANK[role] < accounts.ROLE_RANK["operator"]:
            accounts.audit(get_db(), "access", "denied", username=principal["username"],
                           object=f"{request.method} {path}", detail="viewer", source="api")
            return jsonify({"error": "your role can view but not change things"}), 403
        if _under(path, _ADMIN_PATHS) and role != "admin":
            accounts.audit(get_db(), "access", "denied", username=principal["username"],
                           object=f"{request.method} {path}", detail="admin only", source="api")
            return jsonify({"error": "only an admin can do that"}), 403
        g.principal = principal
        return None

    if edition.IS_PRO:
        # Pro routes attach to the shared api blueprint when imported. Trail has no such package.
        from eaglescope.pro import routes as _pro_routes  # noqa: F401

    app.register_blueprint(api)

    @app.get("/sign/<token>")
    def customer_signing_page(token: str):
        # The page holds no data. It asks for the password before showing anything.
        # The token is in the URL, so it must not leak to other sites in a Referer.
        response = send_from_directory(HERE / "static" / "sign", "sign.html")
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response
    app.teardown_appcontext(close_db)

    @app.get("/")
    def index():
        return render_template("index.html", config_hash=cfg.config_hash)

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "config_hash": cfg.config_hash}

    return app
