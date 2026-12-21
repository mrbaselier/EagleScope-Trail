"""Per-project notification settings: what fires, and where it goes.

Stored in the database (migration 024), managed from the web app. Nothing here
is read from a file in the repository, because a webhook URL is a credential.

The shape handed to the alert builder is `{enabled, triggers, targets, delivery}`, so
the builder does not change.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from typing import Any
from urllib.parse import urlsplit

from eaglescope.ingest.store import now_iso

SEVERITIES = ("critical", "high", "medium", "low")
GRADES = ("high", "medium", "low")
MAX_TARGETS = 10
MAX_WATCHES = 10

# Where to post. "file" is internal: the tests and `notify` previews use it, and
# it cannot be added from the web app.
KINDS = {
    "slack": "Slack (incoming webhook)",
    "teams": "Microsoft Teams (Workflows webhook)",
    "discord": "Discord (channel webhook)",
    "signal": "Signal (via a signal-cli REST bridge)",
    "webhook": "Generic webhook (the alert as JSON)",
}
_INTERNAL_KINDS = {"file"}

# The starting values for a new project. It starts switched off, so nothing is sent
# until someone turns it on.
DEFAULT_TRIGGERS: dict[str, dict[str, Any]] = {
    "new_findings": {"enabled": True, "min_severity": "high", "max_listed": 15},
    "new_hosts": {"enabled": True, "max_listed": 20},
    "worsened": {"enabled": True, "min_score_delta": 15, "max_listed": 10},
    "takeover": {"enabled": True, "min_grade": "medium", "max_listed": 20},
    "posture_drop": {"enabled": True, "min_points": 3},
    "product_watch": {"enabled": True, "max_listed": 15, "watches": []},
    "data_quality": {"enabled": True},
}
DELIVERY = {"timeout": 10, "retries": 2, "retry_delay": 2}

_ALLOWED_KEYS = {
    "new_findings": {"enabled", "min_severity", "max_listed"},
    "new_hosts": {"enabled", "max_listed"},
    "worsened": {"enabled", "min_score_delta", "max_listed"},
    "takeover": {"enabled", "min_grade", "max_listed"},
    "posture_drop": {"enabled", "min_points"},
    "product_watch": {"enabled", "max_listed", "watches"},
    "data_quality": {"enabled"},
}
_WATCH_KEYS = {"name", "severity", "products"}
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-()]{0,63}$")
_PHONE = re.compile(r"^\+[1-9][0-9]{6,14}$")
_GROUP = re.compile(r"^group\.[A-Za-z0-9+/=]{10,}$")


class NotifyError(ValueError):
    """A setting was refused. The message says what to change."""


# ── Validation ──────────────────────────────────────────────────────────────

def _int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
        raise NotifyError(f"{name} must be a whole number")
    if not low <= int(value) <= high:
        raise NotifyError(f"{name} must be between {low} and {high}")
    return int(value)


def validate_triggers(raw: Any) -> dict[str, dict[str, Any]]:
    """Check and normalise the trigger settings. Unknown names and keys are refused,
    so a typo cannot silently turn a trigger off."""
    if not isinstance(raw, dict):
        raise NotifyError("triggers must be an object")
    out: dict[str, dict[str, Any]] = {}
    for name, defaults in DEFAULT_TRIGGERS.items():
        given = raw.get(name, {})
        if not isinstance(given, dict):
            raise NotifyError(f"{name} must be an object")
        unknown = set(given) - _ALLOWED_KEYS[name]
        if unknown:
            raise NotifyError(f"{name}: unknown setting {sorted(unknown)[0]!r}")
        spec = {**defaults, **given}
        spec["enabled"] = bool(spec.get("enabled", True))
        if name == "new_findings":
            spec["min_severity"] = _choice(spec["min_severity"], SEVERITIES, "min_severity")
            spec["max_listed"] = _int(spec["max_listed"], "max_listed", 1, 100)
        elif name == "new_hosts":
            spec["max_listed"] = _int(spec["max_listed"], "max_listed", 1, 100)
        elif name == "worsened":
            spec["min_score_delta"] = _int(spec["min_score_delta"], "min_score_delta", 1, 100)
            spec["max_listed"] = _int(spec["max_listed"], "max_listed", 1, 100)
        elif name == "takeover":
            spec["min_grade"] = _choice(spec["min_grade"], GRADES, "min_grade")
            spec["max_listed"] = _int(spec["max_listed"], "max_listed", 1, 100)
        elif name == "posture_drop":
            spec["min_points"] = _int(spec["min_points"], "min_points", 1, 100)
        elif name == "product_watch":
            spec["max_listed"] = _int(spec["max_listed"], "max_listed", 1, 100)
            spec["watches"] = _watches(spec["watches"])
        out[name] = spec
    return out


def _choice(value: Any, allowed: tuple[str, ...], name: str) -> str:
    if value not in allowed:
        raise NotifyError(f"{name} must be one of: {', '.join(allowed)}")
    return value


def _watches(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise NotifyError("watches must be a list")
    if len(raw) > MAX_WATCHES:
        raise NotifyError(f"at most {MAX_WATCHES} product watches")
    out = []
    for item in raw:
        if not isinstance(item, dict) or set(item) - _WATCH_KEYS:
            raise NotifyError("each watch has a name, a severity and a list of products")
        name = str(item.get("name", "")).strip()
        if not _NAME.match(name):
            raise NotifyError(f"watch name {name!r} must be 1-64 letters, digits or simple punctuation")
        products = item.get("products") or []
        if not isinstance(products, list) or not all(isinstance(p, str) and p.strip() for p in products):
            raise NotifyError(f"watch {name}: products must be a list of text values")
        out.append({"name": name,
                    "severity": _choice(item.get("severity", "high"), SEVERITIES, "watch severity"),
                    "products": [p.strip() for p in products]})
    return out


def validate_url(kind: str, url: str) -> str:
    """Require https, so a webhook is not posted in clear text. Plain http is
    allowed only for a loopback address, which is how a local bridge is reached."""
    url = (url or "").strip()
    if not url:
        raise NotifyError("the URL is required")
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.username or parts.password:
        raise NotifyError("put no credentials in the URL")
    if parts.scheme == "https" and host:
        return url
    if parts.scheme == "http" and host and _is_loopback(host):
        return url
    raise NotifyError("the URL must start with https:// (http:// is allowed only for localhost)")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_target(kind: str, name: str, url: str, extra: Any) -> tuple[str, dict[str, Any]]:
    """Check one target. Returns the URL and the extra settings it needs."""
    if kind not in KINDS:
        raise NotifyError(f"kind must be one of: {', '.join(KINDS)}")
    name = (name or "").strip()
    if not _NAME.match(name):
        raise NotifyError("the name must be 1-64 letters, digits or simple punctuation")
    url = validate_url(kind, url)
    extra = extra or {}
    if kind == "signal":
        sender = str(extra.get("sender", "")).strip()
        recipients = extra.get("recipients") or []
        if isinstance(recipients, str):
            recipients = [r.strip() for r in recipients.split(",") if r.strip()]
        if not _PHONE.match(sender):
            raise NotifyError("Signal needs the sender number in international form, e.g. +31600000000")
        if not recipients:
            raise NotifyError("Signal needs at least one recipient number or group id")
        for r in recipients:
            if not (_PHONE.match(r) or _GROUP.match(r)):
                raise NotifyError(f"recipient {r!r} must be a phone number (+…) or a group id")
        return url, {"sender": sender, "recipients": list(recipients)}
    return url, {}


# ── Reading ─────────────────────────────────────────────────────────────────

def mask_url(url: str) -> str:
    """Show where a webhook goes, never its path: the path of a Slack, Teams or Discord
    webhook is the secret itself. Targets are told apart by their names."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname or '?'}/…"


def _mask_number(number: str) -> str:
    return f"{number[:3]}…{number[-2:]}" if len(number) > 6 else "…"


def settings_for(conn: sqlite3.Connection, project_id: int) -> dict[str, Any]:
    """The project's settings, as the web app shows them. URLs are masked."""
    row = conn.execute("SELECT enabled, triggers FROM notify_settings WHERE project_id = ?",
                       (project_id,)).fetchone()
    triggers = json.loads(row["triggers"]) if row else {}
    return {
        "enabled": bool(row["enabled"]) if row else False,
        "triggers": validate_triggers(triggers) if triggers else validate_triggers({}),
        "targets": [target_public(t) for t in conn.execute(
            "SELECT * FROM notify_targets WHERE project_id = ? ORDER BY id", (project_id,))],
        "kinds": KINDS,
        "delivery": DELIVERY,
    }


def target_public(row: sqlite3.Row) -> dict[str, Any]:
    extra = json.loads(row["extra"] or "{}")
    if row["kind"] == "signal":
        extra = {"sender": _mask_number(extra.get("sender", "")),
                 "recipients": [_mask_number(r) for r in extra.get("recipients", [])]}
    else:
        extra = {}
    return {"id": row["id"], "name": row["name"], "kind": row["kind"],
            "url": mask_url(row["url"]), "extra": extra,
            "enabled": bool(row["enabled"]), "redact": bool(row["redact"])}


def project_config(conn: sqlite3.Connection, project_id: int) -> dict[str, Any]:
    """The full config for the alert builder, with live URLs. Server-side only."""
    row = conn.execute("SELECT enabled, triggers FROM notify_settings WHERE project_id = ?",
                       (project_id,)).fetchone()
    triggers = validate_triggers(json.loads(row["triggers"])) if row else validate_triggers({})
    targets = [{"id": t["id"], "name": t["name"], "kind": t["kind"], "url": t["url"],
                "enabled": bool(t["enabled"]), "redact": bool(t["redact"]),
                **json.loads(t["extra"] or "{}")}
               for t in conn.execute(
                   "SELECT * FROM notify_targets WHERE project_id = ? ORDER BY id", (project_id,))]
    return {"enabled": bool(row["enabled"]) if row else False,
            "triggers": triggers, "targets": targets, "delivery": dict(DELIVERY)}


# ── Writing ─────────────────────────────────────────────────────────────────

def save_settings(conn: sqlite3.Connection, project_id: int, *, enabled: bool,
                  triggers: Any) -> None:
    clean = validate_triggers(triggers)
    conn.execute(
        """INSERT INTO notify_settings (project_id, enabled, triggers, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(project_id) DO UPDATE SET enabled = excluded.enabled,
             triggers = excluded.triggers, updated_at = excluded.updated_at""",
        (project_id, 1 if enabled else 0, json.dumps(clean), now_iso()))
    conn.commit()


def add_target(conn: sqlite3.Connection, project_id: int, *, kind: str, name: str,
               url: str, extra: Any = None, redact: bool = False) -> int:
    count = conn.execute("SELECT COUNT(*) FROM notify_targets WHERE project_id = ?",
                         (project_id,)).fetchone()[0]
    if count >= MAX_TARGETS:
        raise NotifyError(f"a project can have at most {MAX_TARGETS} notification targets")
    clean_url, clean_extra = validate_target(kind, name, url, extra)
    if conn.execute("SELECT 1 FROM notify_targets WHERE project_id = ? AND name = ?",
                    (project_id, name.strip())).fetchone():
        raise NotifyError(f"there is already a target called {name.strip()}")
    cur = conn.execute(
        """INSERT INTO notify_targets (project_id, name, kind, url, extra, enabled, redact, created_at)
           VALUES (?, ?, ?, ?, ?, 1, ?, ?)""",
        (project_id, name.strip(), kind, clean_url, json.dumps(clean_extra),
         1 if redact else 0, now_iso()))
    conn.commit()
    return int(cur.lastrowid)


def update_target(conn: sqlite3.Connection, project_id: int, target_id: int, *,
                  enabled: bool | None = None, redact: bool | None = None) -> None:
    row = _target(conn, project_id, target_id)
    if enabled is not None:
        conn.execute("UPDATE notify_targets SET enabled = ? WHERE id = ?",
                     (1 if enabled else 0, row["id"]))
    if redact is not None:
        conn.execute("UPDATE notify_targets SET redact = ? WHERE id = ?",
                     (1 if redact else 0, row["id"]))
    conn.commit()


def remove_target(conn: sqlite3.Connection, project_id: int, target_id: int) -> None:
    row = _target(conn, project_id, target_id)
    conn.execute("DELETE FROM notify_targets WHERE id = ?", (row["id"],))
    conn.commit()


def _target(conn: sqlite3.Connection, project_id: int, target_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM notify_targets WHERE id = ? AND project_id = ?",
                       (target_id, project_id)).fetchone()
    if row is None:
        raise NotifyError("no such target in this project")
    return row
