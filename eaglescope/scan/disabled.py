"""Domains and addresses disabled for a project.

A disabled domain covers itself and every subdomain. A disabled address covers only
that address. Anything that would send traffic to a disabled name is refused or
dropped before it leaves: scans, schedules, re-checks and Nuclei runs.
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
MAX_VALUES = 500


class DisabledError(ValueError):
    """A value that cannot be disabled. The message is shown to the operator."""


def normalise(value: str) -> str:
    """A domain or an IP address in lower case without a trailing dot. Refuses anything
    else, so a typo cannot silently disable nothing."""
    text = (value or "").strip().lower().rstrip(".")
    if not text:
        raise DisabledError("empty value")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    labels = text.split(".")
    if len(text) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        raise DisabledError(f"{value!r} is not a domain or an IP address")
    return text


def load(conn: sqlite3.Connection, project_id: int) -> frozenset[str]:
    return frozenset(r[0] for r in conn.execute(
        "SELECT value FROM disabled_targets WHERE project_id = ?", (project_id,)))


def load_for_slug(conn: sqlite3.Connection, slug: str | None) -> frozenset[str]:
    if not slug:
        return frozenset()
    row = conn.execute("SELECT id FROM projects WHERE slug = ?", (slug,)).fetchone()
    return load(conn, row[0]) if row else frozenset()


def is_disabled(name: str, disabled: frozenset[str] | set[str]) -> bool:
    """True when the name, or a domain it sits under, is disabled."""
    if not disabled:
        return False
    text = (name or "").strip().lower().rstrip(".")
    if text in disabled:
        return True
    # Strip a port if one was given, e.g. "api.example.com:443".
    if ":" in text and not text.count(":") > 1:
        host = text.rsplit(":", 1)[0]
        if host in disabled:
            return True
        text = host
    try:
        ipaddress.ip_address(text)
        return False  # an address has no subdomains
    except ValueError:
        pass
    parts = text.split(".")
    return any(".".join(parts[i:]) in disabled for i in range(1, len(parts)))


def filter_names(names, disabled) -> list[str]:
    return [n for n in names if not is_disabled(n, disabled)]
