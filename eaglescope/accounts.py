"""Named accounts: passwords, MFA, roles, sessions, API tokens and the audit log.

Standard library only (hashlib.scrypt, hmac, secrets), because the project's
only runtime dependency is Flask.

Rules this module enforces, whatever calls it:
- passwords are stored as scrypt hashes, never in clear;
- every login needs a password and a current TOTP code (or a one-time recovery
  code); MFA is enrolled on the first login after an account is created;
- five wrong passwords or codes lock an account for 15 minutes;
- a TOTP code can be used once (replay guard);
- sessions expire after 30 minutes idle and 12 hours in all;
- session and token values are stored only as SHA-256 hashes;
- the last active admin cannot be disabled or demoted.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import struct
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

SESSION_COOKIE = "eagle_session"
SESSION_IDLE = timedelta(minutes=30)
SESSION_ABSOLUTE = timedelta(hours=12)
TOKEN_DEFAULT_DAYS = 90

# What a token may do. "full" is the user's own role, as before. The others are
# narrower and never reach admin routes, token or user management, settings, reset,
# notifications (their targets are credentials), or agreement and draft writes.
TOKEN_SCOPES = ("full", "read", "scan", "verify")
_TOKEN_NEVER = ("/api/tokens", "/api/users", "/api/audit", "/api/reset", "/api/settings",
                "/api/auth", "/api/agreements")
_SCOPE_WRITES = {
    "scan": (
        r"^/api/(ingest|scan|endpoints/recheck|schedules)(/|$)",
        r"^/api/projects$",
        r"^/api/projects/[^/]+/schedules$",
        r"^/api/runs/\d+/(archive|unarchive)$",
    ),
    "verify": (
        r"^/api/verify/(preview|runs)$",
        r"^/api/verify/runs/\d+/cancel$",
    ),
}
_NEVER_RE = (r"^/api/projects/[^/]+/(notify|agreements|agreement-drafts)(/|$)",)
TOKEN_MAX_DAYS = 365
LOCK_AFTER = 5
LOCK_FOR = timedelta(minutes=15)
# What every failed sign-in says, whatever the reason. A different message for a locked account, an
# unknown name, or a right password with a wrong code would let anyone learn which names exist and
# which passwords are right. The audit log keeps the real reason for admins.
GENERIC_LOGIN_ERROR = "the username, password or code is not right"
MIN_PASSWORD = 12
ROLES = ("admin", "operator", "viewer")
ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}
ISSUER = "EagleScope"

# scrypt cost: about 50 ms here, enough to make offline guessing slow.
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


class AccountError(Exception):
    """A request that cannot be done. The message is safe to show the user."""


class LoginError(AccountError):
    """A login that failed. Messages are deliberately vague about which part was wrong."""


def now() -> datetime:
    return datetime.now(UTC)


def _iso(ts: datetime) -> str:
    return ts.isoformat(timespec="seconds")


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


# ── passwords ────────────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    n, r, p = _SCRYPT["n"], _SCRYPT["r"], _SCRYPT["p"]
    return (f"scrypt${n}${r}${p}${base64.b64encode(salt).decode()}"
            f"${base64.b64encode(digest).decode()}")


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt_b64, digest_b64 = stored.split("$")
        digest = hashlib.scrypt(password.encode("utf-8"),
                                salt=base64.b64decode(salt_b64),
                                n=int(n), r=int(r), p=int(p),
                                dklen=len(base64.b64decode(digest_b64)))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, base64.b64decode(digest_b64))


def check_new_password(password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AccountError(f"the password must be at least {MIN_PASSWORD} characters")
    if password.strip() != password or not password.strip():
        raise AccountError("the password cannot start or end with spaces")


# ── TOTP (RFC 6238, SHA-1, 6 digits, 30 seconds) ───────────────────────────

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    padded = secret.upper() + "=" * (-len(secret) % 8)
    return base64.b32decode(padded)


def _hotp(key: bytes, counter: int) -> str:
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_at(secret: str, step: int) -> str:
    return _hotp(_key(secret), step)


def totp_match(secret: str, code: str, last_step: int, *, at: float | None = None) -> int | None:
    """The time step the code matches (allowing one step either side), or None.

    A step at or before `last_step` is refused, so one code works once."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6 and secret):
        return None
    current = int((time.time() if at is None else at) // 30)
    key = _key(secret)
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(_hotp(key, step), code):
            return step
    return None


def otpauth_uri(username: str, secret: str) -> str:
    label = quote(f"{ISSUER}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}"


# ── recovery codes (one use each, stored hashed) ───────────────────────────

def new_recovery_codes(count: int = 8) -> list[str]:
    return [f"{h[:5]}-{h[5:]}" for h in (secrets.token_hex(5) for _ in range(count))]


def _recovery_hash(code: str) -> str:
    return hashlib.sha256(code.lower().replace("-", "").replace(" ", "").encode()).hexdigest()


def _use_recovery_code(conn: sqlite3.Connection, user: sqlite3.Row, code: str) -> bool:
    """Accept a recovery code once: it is removed from the stored list if it matches."""
    hashes = json.loads(user["recovery_hashes"] or "[]")
    digest = _recovery_hash(code)
    if digest not in hashes:
        return False
    hashes.remove(digest)
    conn.execute("UPDATE users SET recovery_hashes = ? WHERE id = ?", (json.dumps(hashes), user["id"]))
    return True


# ── tokens for sessions and API access ─────────────────────────────────────

def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# ── users ────────────────────────────────────────────────────────────────────

def user_by_name(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()


def user_by_id(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def user_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def _active_admins(conn: sqlite3.Connection, excluding: int | None = None) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled_at IS NULL AND id IS NOT ?",
        (excluding,)).fetchone()[0]


def create_user(conn: sqlite3.Connection, *, username: str, password: str, role: str,
                display_name: str = "", must_change: bool = True) -> int:
    username = username.strip()
    if not username or len(username) > 64 or any(c.isspace() for c in username):
        raise AccountError("the username must be 1–64 characters with no spaces")
    if role not in ROLES:
        raise AccountError(f"the role must be one of: {', '.join(ROLES)}")
    check_new_password(password)
    if user_by_name(conn, username):
        raise AccountError(f"there is already a user called {username}")
    cur = conn.execute(
        "INSERT INTO users (username, display_name, role, password_hash, must_change_password, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (username, display_name.strip(), role, hash_password(password),
         1 if must_change else 0, _iso(now())))
    conn.commit()
    return cur.lastrowid


def set_role(conn: sqlite3.Connection, user_id: int, role: str, actor_id: int | None) -> None:
    if role not in ROLES:
        raise AccountError(f"the role must be one of: {', '.join(ROLES)}")
    user = user_by_id(conn, user_id)
    if user is None:
        raise AccountError("no such user")
    if user["role"] == "admin" and role != "admin" and _active_admins(conn, excluding=user_id) == 0:
        raise AccountError("this is the last active admin, so its role cannot be lowered")
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    conn.commit()


def disable_user(conn: sqlite3.Connection, user_id: int, actor_id: int | None) -> None:
    user = user_by_id(conn, user_id)
    if user is None:
        raise AccountError("no such user")
    if actor_id is not None and actor_id == user_id:
        raise AccountError("you cannot disable your own account")
    if user["role"] == "admin" and _active_admins(conn, excluding=user_id) == 0:
        raise AccountError("this is the last active admin, so it cannot be disabled")
    conn.execute("UPDATE users SET disabled_at = ? WHERE id = ?", (_iso(now()), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.execute("UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                 (_iso(now()), user_id))
    conn.commit()


def enable_user(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute("UPDATE users SET disabled_at = NULL WHERE id = ?", (user_id,))
    conn.commit()


def reset_mfa(conn: sqlite3.Connection, user_id: int) -> None:
    """The next login enrols a new authenticator. Existing sessions end."""
    conn.execute("UPDATE users SET mfa_confirmed = 0, totp_secret = '', totp_last_step = -1,"
                 " recovery_hashes = '[]' WHERE id = ?", (user_id,))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()


def reset_password(conn: sqlite3.Connection, user_id: int, password: str) -> None:
    """Set a new password the person must change at their next login."""
    check_new_password(password)
    conn.execute("UPDATE users SET password_hash = ?, must_change_password = 1,"
                 " failed_logins = 0, locked_until = NULL WHERE id = ?",
                 (hash_password(password), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()


def change_password(conn: sqlite3.Connection, user_id: int, current: str, new: str,
                    keep_token_hash: str | None = None) -> None:
    user = user_by_id(conn, user_id)
    if user is None or not verify_password(current or "", user["password_hash"]):
        raise AccountError("the current password is not right")
    check_new_password(new)
    if verify_password(new, user["password_hash"]):
        raise AccountError("choose a password different from the current one")
    conn.execute("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                 (hash_password(new), user_id))
    # Every other session ends; the one changing the password stays signed in.
    if keep_token_hash:
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                     (user_id, keep_token_hash))
    else:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()


# ── login ────────────────────────────────────────────────────────────────────

def _record_failure(conn: sqlite3.Connection, user: sqlite3.Row) -> None:
    failures = user["failed_logins"] + 1
    locked = None
    if failures >= LOCK_AFTER:
        locked = _iso(now() + LOCK_FOR)
        failures = 0
    conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                 (failures, locked, user["id"]))
    conn.commit()


def login(conn: sqlite3.Connection, username: str, password: str, code: str = "",
          *, source: str = "web") -> dict:
    """Check a login. Returns {"status": "ok", "user_id": n} or, for an account
    that has not yet enrolled MFA, {"status": "enrol", "secret", "uri", "recovery_codes"}.
    Raises LoginError when the login is refused."""
    user = user_by_name(conn, username or "")
    if user is None:
        verify_password(password or "", hash_password("x" * MIN_PASSWORD))  # same cost either way
        audit(conn, "login", "failed", username=username or "", detail="unknown user", source=source)
        raise LoginError(GENERIC_LOGIN_ERROR)
    name = user["username"]
    if user["disabled_at"]:
        audit(conn, "login", "denied", username=name, detail="disabled", source=source)
        raise LoginError(GENERIC_LOGIN_ERROR)
    locked = _parse(user["locked_until"])
    if locked and locked > now():
        audit(conn, "login", "denied", username=name, detail="locked", source=source)
        raise LoginError(GENERIC_LOGIN_ERROR)
    if not verify_password(password or "", user["password_hash"]):
        _record_failure(conn, user)
        audit(conn, "login", "failed", username=name, detail="password", source=source)
        raise LoginError(GENERIC_LOGIN_ERROR)

    if not user["mfa_confirmed"]:
        if not code:
            # First login after creation: start enrolment. Nothing is confirmed yet.
            secret = new_totp_secret()
            codes = new_recovery_codes()
            conn.execute("UPDATE users SET totp_secret = ?, totp_last_step = -1, recovery_hashes = ?"
                         " WHERE id = ?",
                         (secret, json.dumps([_recovery_hash(c) for c in codes]), user["id"]))
            conn.commit()
            return {"status": "enrol", "secret": secret,
                    "uri": otpauth_uri(name, secret), "recovery_codes": codes}
        step = totp_match(user["totp_secret"], code, user["totp_last_step"])
        if step is None:
            _record_failure(conn, user)
            audit(conn, "login", "failed", username=name, detail="mfa enrolment", source=source)
            raise LoginError(GENERIC_LOGIN_ERROR)
        conn.execute("UPDATE users SET mfa_confirmed = 1, totp_last_step = ? WHERE id = ?",
                     (step, user["id"]))
        audit(conn, "mfa.enrol", "ok", username=name, source=source)
    else:
        step = totp_match(user["totp_secret"], code, user["totp_last_step"]) if code else None
        if step is not None:
            conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user["id"]))
        elif code and _use_recovery_code(conn, user, code):
            audit(conn, "login.recovery_code", "ok", username=name, source=source)
        else:
            _record_failure(conn, user)
            audit(conn, "login", "failed", username=name, detail="mfa code", source=source)
            raise LoginError(GENERIC_LOGIN_ERROR)

    conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ?"
                 " WHERE id = ?", (_iso(now()), user["id"]))
    conn.commit()
    audit(conn, "login", "ok", username=name, source=source)
    return {"status": "ok", "user_id": user["id"]}


def confirm_mfa(conn: sqlite3.Connection, user_id: int, code: str) -> bool:
    """Check a fresh authenticator code for a sensitive action (signing an agreement).

    Uses the same replay guard as sign-in, so a code that signed something cannot
    be used again. Recovery codes are not accepted here."""
    user = user_by_id(conn, user_id)
    if user is None or not user["mfa_confirmed"]:
        return False
    step = totp_match(user["totp_secret"], code, user["totp_last_step"])
    if step is None:
        return False
    conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user_id))
    conn.commit()
    return True


# ── sessions ─────────────────────────────────────────────────────────────────

def create_session(conn: sqlite3.Connection, user_id: int) -> tuple[str, str]:
    """Returns (cookie value, CSRF token). Only hashes are stored."""
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    ts = _iso(now())
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, created_at, last_seen, expires_at)"
                 " VALUES (?, ?, ?, ?, ?, ?)",
                 (_digest(token), user_id, csrf, ts, ts, _iso(now() + SESSION_ABSOLUTE)))
    conn.commit()
    return token, csrf


def session_principal(conn: sqlite3.Connection, token: str) -> dict | None:
    row = conn.execute(
        "SELECT s.token_hash, s.csrf, s.last_seen, s.expires_at, u.id AS user_id, u.username,"
        " u.role, u.must_change_password, u.disabled_at FROM sessions s"
        " JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (_digest(token),)).fetchone()
    if row is None:
        return None
    current = now()
    if row["disabled_at"] or _parse(row["expires_at"]) <= current or \
            _parse(row["last_seen"]) + SESSION_IDLE <= current:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (row["token_hash"],))
        conn.commit()
        return None
    conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
                 (_iso(current), row["token_hash"]))
    conn.commit()
    return {"kind": "session", "user_id": row["user_id"], "username": row["username"],
            "role": row["role"], "must_change": bool(row["must_change_password"]),
            "csrf": row["csrf"], "token_hash": row["token_hash"]}


def end_session(conn: sqlite3.Connection, token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_digest(token),))
    conn.commit()


# ── API tokens ───────────────────────────────────────────────────────────────

def scope_allows(scope: str, method: str, path: str) -> bool:
    """May a token with this scope make this request? Admin-only and credential routes
    are refused to every scope except "full"."""
    import re

    if scope == "full":
        return True
    if any(path == p or path.startswith(p + "/") for p in _TOKEN_NEVER):
        return False
    if method in ("GET", "HEAD"):
        return not any(re.search(r, path) for r in _NEVER_RE)
    if method != "POST":
        return False
    if any(re.search(r, path) for r in _NEVER_RE):
        return False
    if scope == "read":
        return False
    return any(re.search(r, path) for r in _SCOPE_WRITES.get(scope, ()))


def create_token(conn: sqlite3.Connection, user_id: int, name: str, days: int = TOKEN_DEFAULT_DAYS,
                 scope: str = "full") -> str:
    name = (name or "").strip()
    if not name or len(name) > 80:
        raise AccountError("give the token a name of 1–80 characters")
    if not 1 <= days <= TOKEN_MAX_DAYS:
        raise AccountError(f"a token lasts 1–{TOKEN_MAX_DAYS} days")
    if scope not in TOKEN_SCOPES:
        raise AccountError("the scope must be one of " + ", ".join(TOKEN_SCOPES))
    token = "esk_" + secrets.token_urlsafe(32)
    ts = now()
    conn.execute("INSERT INTO api_tokens (user_id, name, token_hash, created_at, expires_at, scope)"
                 " VALUES (?, ?, ?, ?, ?, ?)",
                 (user_id, name, _digest(token), _iso(ts), _iso(ts + timedelta(days=days)), scope))
    conn.commit()
    return token


def list_tokens(conn: sqlite3.Connection, user_id: int | None = None) -> list[sqlite3.Row]:
    if user_id is None:
        return conn.execute("SELECT t.*, u.username FROM api_tokens t JOIN users u ON u.id = t.user_id"
                            " ORDER BY t.id DESC").fetchall()
    return conn.execute("SELECT t.*, u.username FROM api_tokens t JOIN users u ON u.id = t.user_id"
                        " WHERE t.user_id = ? ORDER BY t.id DESC", (user_id,)).fetchall()


def revoke_token(conn: sqlite3.Connection, token_id: int, actor_id: int, actor_is_admin: bool) -> None:
    row = conn.execute("SELECT user_id, revoked_at FROM api_tokens WHERE id = ?", (token_id,)).fetchone()
    if row is None:
        raise AccountError("no such token")
    if row["user_id"] != actor_id and not actor_is_admin:
        raise AccountError("you can only revoke your own tokens")
    if row["revoked_at"] is None:
        conn.execute("UPDATE api_tokens SET revoked_at = ? WHERE id = ?", (_iso(now()), token_id))
        conn.commit()


def token_principal(conn: sqlite3.Connection, token: str) -> dict | None:
    row = conn.execute(
        "SELECT t.id, t.expires_at, t.revoked_at, t.scope, u.id AS user_id, u.username, u.role,"
        " u.disabled_at, u.must_change_password FROM api_tokens t JOIN users u ON u.id = t.user_id"
        " WHERE t.token_hash = ?", (_digest(token),)).fetchone()
    if row is None or row["revoked_at"] or row["disabled_at"] or _parse(row["expires_at"]) <= now():
        return None
    conn.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (_iso(now()), row["id"]))
    conn.commit()
    return {"kind": "token", "user_id": row["user_id"], "username": row["username"],
            "role": row["role"], "must_change": bool(row["must_change_password"]),
            "scope": row["scope"], "csrf": None, "token_hash": None}


def request_principal(conn: sqlite3.Connection, headers, cookies) -> dict | None:
    """Who is asking: an API token (Authorization: Bearer esk_...) or a session cookie."""
    auth = headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        value = auth[len("Bearer "):].strip()
        return token_principal(conn, value) if value.startswith("esk_") else None
    cookie = cookies.get(SESSION_COOKIE, "")
    return session_principal(conn, cookie) if cookie else None


# ── audit ────────────────────────────────────────────────────────────────────

def audit(conn: sqlite3.Connection, action: str, outcome: str, *, username: str = "",
          object: str = "", detail: str = "", source: str = "web") -> None:
    conn.execute("INSERT INTO audit_events (at, username, action, object, outcome, detail, source)"
                 " VALUES (?, ?, ?, ?, ?, ?, ?)",
                 (_iso(now()), username, action, object, outcome, detail[:500], source))
    conn.commit()


def list_audit(conn: sqlite3.Connection, limit: int = 200) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                        (max(1, min(limit, 1000)),)).fetchall()
