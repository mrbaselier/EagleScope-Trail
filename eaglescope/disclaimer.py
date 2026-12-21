"""The disclaimer each installation accepts on its first start, and again after a major upgrade.

The acceptance is stored once per installation with the major version it was given for, who
accepted it, and when. A later major version asks again; minor and patch releases do not.
"""
from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

from eaglescope import __version__

TITLE = "EagleScope – Disclaimer & Acceptance"
PARAGRAPHS = [
    "EagleScope is designed as a sovereign, on-premise security assessment tool, with a focus on keeping "
    "your data under your control and within your own infrastructure wherever possible. EagleScope does not "
    "store or process your operational scan data on its servers. The only information retained on EagleScope's "
    "infrastructure is license-related information. For further details about what data may leave your "
    "environment, please consult the Data Security document, available on our website.",
    "By using EagleScope, you automatically agree to our Terms of Service, our Data Processing and Security Testing Agreements, all available on our website.",
    "EagleScope is provided for authorized security assessment purposes only. You are solely responsible for "
    "ensuring that you have explicit permission and legal authorization to scan any endpoints, systems, "
    "networks, or infrastructure using the software.",
    "EagleScope is used entirely at your own risk. To the maximum extent permitted by applicable law, EagleScope "
    "and its providers accept no liability for any damage, disruption, data loss, or other harm resulting from "
    "the use or misuse of the software.",
    "EagleScope requires an active internet connection to verify your license. Please ensure that your network "
    "or firewall configuration allows outbound connectivity to the EagleScope licensing service. Without this "
    "connection, EagleScope cannot validate your license, and licensed features may remain unavailable.",
    "By proceeding, you confirm that you have read and agree to these conditions.",
]


def major() -> str:
    return __version__.split(".")[0]


def status(conn: sqlite3.Connection) -> dict:
    row = conn.execute("SELECT disclaimer_major, disclaimer_by, disclaimer_at FROM site_settings WHERE id = 1").fetchone()
    accepted_major = row[0] if row else None
    return {
        "required": accepted_major != major(),
        "major": major(),
        "accepted_by": (row[1] if row and accepted_major == major() else None),
        "accepted_at": (row[2] if row and accepted_major == major() else None),
        "title": TITLE,
        "paragraphs": PARAGRAPHS,
    }


def pending(conn: sqlite3.Connection) -> bool:
    return status(conn)["required"]


def accept(conn: sqlite3.Connection, username: str) -> dict:
    conn.execute("INSERT OR IGNORE INTO site_settings (id) VALUES (1)")
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("UPDATE site_settings SET disclaimer_major = ?, disclaimer_by = ?, disclaimer_at = ? WHERE id = 1",
                 (major(), username, now))
    conn.commit()
    return status(conn)
