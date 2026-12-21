"""Build and send a project's alert for one run. Shared by the automatic path (after
every ingest) and `eaglescope notify`, so the two cannot disagree about what is sent.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from eaglescope.notify import alerts, config, sinks


def known_hosts(conn: sqlite3.Connection, project_id: int) -> list[str]:
    """Every hostname in the project. An alert can name a host seen in an earlier run,
    and redaction can only rewrite names it has been shown."""
    return [r["host"] for r in conn.execute(
        "SELECT DISTINCT e.host FROM endpoints e JOIN runs r ON r.id = e.run_id "
        "WHERE r.project_id = ?", (project_id,))]


def run_alert(conn: sqlite3.Connection, run: sqlite3.Row, *, takeover_cfg: dict | None = None,
              include_sent: bool = False) -> tuple[dict[str, Any], alerts.Alert]:
    cfg = config.project_config(conn, run["project_id"])
    alert = alerts.build_alert(conn, run, cfg, takeover_cfg=takeover_cfg or {},
                               include_sent=include_sent)
    return cfg, alert


def send(conn: sqlite3.Connection, run: sqlite3.Row, cfg: dict[str, Any],
         alert: alerts.Alert, *, data_dir=None, only: list[str] | None = None,
         dry_run: bool = False) -> list[tuple[str, bool, str]]:
    """Deliver to each enabled target and write the ledger. Returns (name, ok, message)
    per target. A failure is recorded as `failed`, never left out, so it is visible."""
    if not alert.items:
        return []
    hosts = known_hosts(conn, run["project_id"])
    results = []
    for target in cfg.get("targets") or []:
        name = target.get("name") or target.get("kind") or "unnamed"
        if not target.get("enabled"):
            continue
        if only and name not in only:
            continue
        if dry_run:
            ok, message = sinks.deliver(alert, target, cfg, data_dir=data_dir,
                                        known_hosts=hosts, dry_run=True)
            results.append((name, ok, message))
            continue
        ok, message = sinks.deliver(alert, target, cfg, data_dir=data_dir, known_hosts=hosts)
        sinks.record(conn, alert, name, alert.items, "sent" if ok else "failed",
                     "" if ok else message)
        results.append((name, ok, message))
    return results


def after_ingest(conn: sqlite3.Connection, app_cfg, run_id: int) -> None:
    """Called once a run is stored. Does nothing unless the project has switched
    notifications on, so an unconfigured project costs one query.

    Never raises: the data is already stored, and a broken webhook must not fail the
    ingest that produced it."""
    import logging

    log = logging.getLogger(__name__)
    try:
        project = conn.execute("SELECT project_id FROM runs WHERE id = ?", (run_id,)).fetchone()
        if project is None:
            return
        row = conn.execute("SELECT enabled FROM notify_settings WHERE project_id = ?",
                           (project["project_id"],)).fetchone()
        if row is None or not row["enabled"]:
            return
        from eaglescope.scoring.rules import load_ruleset

        run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        cfg, alert = run_alert(conn, run, takeover_cfg=load_ruleset(app_cfg.config_dir).takeover)
        send(conn, run, cfg, alert, data_dir=app_cfg.data_dir)
    except Exception:  # noqa: BLE001 — see docstring
        log.exception("notification after ingest failed for run %s", run_id)
