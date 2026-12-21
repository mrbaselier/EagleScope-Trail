"""Shared test setup: an admin account and an API token for it.

The API routes need a signed-in user. Tests that are not about sign-in use
this token instead of a key header, so they exercise the real gate.
"""

from __future__ import annotations

from eaglescope import accounts
from eaglescope.db.connection import connect
from eaglescope.db.migrate import migrate

ADMIN = "test-admin"
PASSWORD = "correct horse battery"


def bearer_for_admin(cfg) -> str:
    conn = connect(cfg.db_path)
    migrate(conn)
    try:
        user = accounts.user_by_name(conn, ADMIN)
        uid = user["id"] if user else accounts.create_user(
            conn, username=ADMIN, password=PASSWORD, role="admin", must_change=False)
        return accounts.create_token(conn, uid, "tests")
    finally:
        conn.close()
