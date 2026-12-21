"""Data behind the dashboard charts: finding age, scan health, posture radar,
finding flow between two runs, host treemap, host bubble and port exposure.

Every figure comes from tables the scan already writes. Nothing here changes a
score, and nothing is invented: where a number needs a field the scanner does not
store (traffic, timeouts), the chart says so rather than guessing.
"""
from __future__ import annotations

import sqlite3
import statistics
from datetime import UTC, datetime
from typing import Any

from eaglescope.analytics import kpis
from eaglescope.ingest import timeseries

STALE_DAYS = 90
AGE_BUCKETS = (
    ("under_30", "Under 30 days", 0, 30),
    ("30_89", "30 to 89 days", 30, 90),
    ("90_179", "90 to 179 days", 90, 180),
    ("180_plus", "180 days or more", 180, None),
)
MAX_TREEMAP_HOSTS = 200
MAX_BUBBLE_HOSTS = 300


def _when(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _share(part: float | None, whole: float | None) -> float | None:
    if part is None or not whole:
        return None
    return round(100 * part / whole, 1)


def _metric(conn: sqlite3.Connection, run_id: int, metric: str,
            dim: str = "all") -> float | None:
    row = conn.execute(
        "SELECT value FROM run_metrics WHERE run_id = ? AND metric = ? AND dim = ? "
        "AND dim_value = 'all'", (run_id, metric, dim)).fetchone()
    return row["value"] if row else None


# ── Finding age ─────────────────────────────────────────────────────────────

def finding_age(conn: sqlite3.Connection, project_id: int) -> dict[str, Any]:
    """How long open findings have been open, and how long fixed ones took.

    Age is measured from the run in which a finding was first seen to today, so
    it answers "how stale is what we still have?". Time to fix runs from first
    seen to the run that resolved it.
    """
    now = datetime.now(UTC)
    open_rows = conn.execute(
        """SELECT f.severity, s.started_at AS first_at
             FROM findings f JOIN runs s ON s.id = f.first_seen_run_id
            WHERE f.project_id = ? AND f.status != 'resolved'""",
        (project_id,)).fetchall()
    ages = []
    counts = {key: 0 for key, *_ in AGE_BUCKETS}
    for row in open_rows:
        first = _when(row["first_at"])
        if first is None:
            continue
        days = max(0, (now - first).days)
        ages.append(days)
        for key, _label, low, high in AGE_BUCKETS:
            if days >= low and (high is None or days < high):
                counts[key] += 1
                break

    fixed = []
    for row in conn.execute(
        """SELECT s.started_at AS first_at, r.started_at AS resolved_at
             FROM findings f
             JOIN runs s ON s.id = f.first_seen_run_id
             JOIN runs r ON r.id = f.resolved_run_id
            WHERE f.project_id = ? AND f.status = 'resolved'""",
        (project_id,)):
        first, resolved = _when(row["first_at"]), _when(row["resolved_at"])
        if first and resolved:
            fixed.append(max(0, (resolved - first).days))

    return {
        "open": len(ages),
        "stale": sum(1 for a in ages if a >= STALE_DAYS),
        "stale_days": STALE_DAYS,
        "median_open_days": round(statistics.median(ages), 1) if ages else None,
        "buckets": [{"key": key, "label": label, "count": counts[key]}
                    for key, label, _low, _high in AGE_BUCKETS],
        "fixed": len(fixed),
        "median_days_to_fix": round(statistics.median(fixed), 1) if fixed else None,
    }


# ── Posture radar ───────────────────────────────────────────────────────────

def radar(conn: sqlite3.Connection, run_id: int) -> list[dict[str, Any]]:
    """Six posture axes, each 0 to 100, higher is better.

    Read from the per-run metrics, so a run looks the same whenever it is opened
    and the previous run can be drawn as a ghost shape.
    """
    hosts = _metric(conn, run_id, "hosts")
    serving = _metric(conn, run_id, "serving")
    axes = [
        ("answered", "Endpoints answered",
         None if (u := _metric(conn, run_id, "scan_unanswered_pct")) is None else round(100 - u, 1)),
        ("resolved", "Names resolved",
         None if (u := _metric(conn, run_id, "scan_unresolved_pct")) is None else round(100 - u, 1)),
        ("no_high", "No critical/high",
         None if not hosts else round(100 * (1 - (_metric(conn, run_id, "hosts_needing_attention") or 0) / hosts), 1)),
        ("clean", "Clean hosts",
         None if not hosts else round(100 * (_metric(conn, run_id, "hosts_clean") or 0) / hosts, 1)),
        ("no_eol", "No end-of-life",
         None if not hosts else round(100 * (1 - (_metric(conn, run_id, "eol_hosts") or 0) / hosts), 1)),
        ("tls", "No cleartext",
         None if not serving else round(100 * (1 - (_metric(conn, run_id, "cleartext_no_upgrade") or 0) / serving), 1)),
    ]
    return [{"key": key, "label": label, "value": value} for key, label, value in axes]


# ── Finding flow between two runs ───────────────────────────────────────────

def flow(conn: sqlite3.Connection, project_id: int, run: sqlite3.Row,
         previous: sqlite3.Row | None) -> dict[str, Any]:
    """Findings open in the previous run, and where each one went.

    Nodes: open last run -> still open / fixed; still open + new -> open now.
    A finding counts as open at a run when it was first seen by then and not yet
    resolved at that run's start, using the stored first-seen and resolved runs.
    """
    if previous is None or not run["started_at"] or not previous["started_at"]:
        return {"available": False, "reason": "Needs a previous run with a start time."}

    started = {r["id"]: r["started_at"] for r in conn.execute(
        "SELECT id, started_at FROM runs WHERE project_id = ?", (project_id,))}

    def open_at(f: sqlite3.Row, when: str) -> bool:
        first = started.get(f["first_seen_run_id"])
        if not first or first > when:
            return False
        if f["status"] == "resolved" and f["resolved_run_id"]:
            resolved = started.get(f["resolved_run_id"])
            return resolved is None or resolved > when
        return True

    findings = conn.execute(
        "SELECT id, severity, status, first_seen_run_id, resolved_run_id "
        "FROM findings WHERE project_id = ?", (project_id,)).fetchall()
    before = {f["id"]: f for f in findings if open_at(f, previous["started_at"])}
    now = {f["id"]: f for f in findings if open_at(f, run["started_at"])}
    kept = [f for i, f in before.items() if i in now]
    fixed = [f for i, f in before.items() if i not in now]
    new = [f for i, f in now.items() if i not in before]

    def by_severity(items: list[sqlite3.Row]) -> dict[str, int]:
        out = dict.fromkeys(kpis.SEVERITY_ORDER, 0)
        for item in items:
            out[item["severity"]] = out.get(item["severity"], 0) + 1
        return {k: v for k, v in out.items() if v}

    nodes = [
        {"id": "before", "label": "Open at previous run", "count": len(before),
         "severity": by_severity(list(before.values()))},
        {"id": "kept", "label": "Still open", "count": len(kept),
         "severity": by_severity(kept)},
        {"id": "fixed", "label": "Fixed", "count": len(fixed),
         "severity": by_severity(fixed)},
        {"id": "new", "label": "New", "count": len(new),
         "severity": by_severity(new)},
        {"id": "now", "label": "Open now", "count": len(now),
         "severity": by_severity(list(now.values()))},
    ]
    links = [
        {"source": "before", "target": "kept", "value": len(kept)},
        {"source": "before", "target": "fixed", "value": len(fixed)},
        {"source": "kept", "target": "now", "value": len(kept)},
        {"source": "new", "target": "now", "value": len(new)},
    ]
    return {"available": True, "nodes": nodes,
            "links": [link for link in links if link["value"]]}


# ── Host treemap and bubble ─────────────────────────────────────────────────

def _host_facts(conn: sqlite3.Connection, run_id: int, project_id: int) -> list[dict[str, Any]]:
    """One record per host: its environment, endpoint count, exposed ports and
    worst open severity. Severity is the project's current open findings, the
    same basis as the executive page."""
    worst: dict[str, str] = {}
    open_count: dict[str, int] = {}
    order = kpis.SEVERITY_ORDER
    for row in conn.execute(
        "SELECT asset_key, severity FROM findings "
        "WHERE project_id = ? AND status != 'resolved'", (project_id,)):
        key = row["asset_key"]
        open_count[key] = open_count.get(key, 0) + 1
        current = worst.get(key)
        if current is None or order.index(row["severity"]) < order.index(current):
            worst[key] = row["severity"]
    endpoints = {r["host"]: r["n"] for r in conn.execute(
        "SELECT host, COUNT(*) AS n FROM endpoints WHERE run_id = ? GROUP BY host",
        (run_id,))}
    facts = []
    for row in conn.execute(
        "SELECT host, env, real_port_count FROM host_rollup WHERE run_id = ?", (run_id,)):
        host = row["host"]
        facts.append({
            "host": host,
            "env": row["env"] or "unknown",
            "endpoints": endpoints.get(host, 0),
            "exposed_ports": row["real_port_count"] or 0,
            "severity": worst.get(host),
            "open_findings": open_count.get(host, 0),
        })
    return facts


def treemap(facts: list[dict[str, Any]]) -> dict[str, Any]:
    """Hosts grouped by environment, sized by endpoint count, coloured by worst
    open severity. Only the largest hosts are kept so the map stays readable."""
    ranked = sorted(facts, key=lambda f: (-f["endpoints"], f["host"]))
    shown = ranked[:MAX_TREEMAP_HOSTS]
    groups: dict[str, list[dict[str, Any]]] = {}
    for fact in shown:
        groups.setdefault(fact["env"], []).append(
            {"label": fact["host"], "size": max(1, fact["endpoints"]),
             "severity": fact["severity"]})
    return {
        "groups": [{"label": env, "children": children}
                   for env, children in sorted(groups.items())],
        "total_hosts": len(facts),
        "shown": len(shown),
        "size_basis": "endpoints per host",
        "colour_basis": "worst open finding",
    }


def bubble(facts: list[dict[str, Any]]) -> dict[str, Any]:
    """Each host: exposed ports across, open findings up, endpoints as size.

    There is no traffic figure in the scan, so size is endpoints per host, and
    that is said in the legend rather than implied to be traffic."""
    ranked = sorted(facts, key=lambda f: (-f["endpoints"], f["host"]))[:MAX_BUBBLE_HOSTS]
    return {
        "points": [{"host": f["host"], "x": f["exposed_ports"],
                    "y": f["open_findings"], "size": max(1, f["endpoints"]),
                    "severity": f["severity"]} for f in ranked],
        "total_hosts": len(facts),
        "x_basis": "exposed ports",
        "y_basis": "open findings",
        "size_basis": "endpoints per host",
    }


# ── Port exposure ───────────────────────────────────────────────────────────

def ports(conn: sqlite3.Connection, run_id: int,
          previous_id: int | None) -> dict[str, Any]:
    """Hosts serving each port now and in the previous run."""
    def read(rid: int | None) -> dict[str, float]:
        if rid is None:
            return {}
        return {r["dim_value"]: r["value"] for r in conn.execute(
            "SELECT dim_value, value FROM run_metrics WHERE run_id = ? "
            "AND metric = 'exposed_hosts' AND dim = 'port'", (rid,))}

    now, before = read(run_id), read(previous_id)
    categories = {r["port"]: r["category"] for r in conn.execute(
        "SELECT port, MAX(port_category) AS category FROM endpoints "
        "WHERE run_id = ? GROUP BY port", (run_id,))}
    rows = []
    for port_text in sorted(set(now) | set(before),
                            key=lambda p: (-(now.get(p) or 0), int(p))):
        current = now.get(port_text)
        prior = before.get(port_text)
        rows.append({
            "port": int(port_text),
            "category": categories.get(int(port_text)) or "",
            "hosts": int(current) if current is not None else 0,
            "previous_hosts": int(prior) if prior is not None else (None if previous_id is None else 0),
        })
    return {"rows": rows[:timeseries.EXPOSED_PORT_LIMIT],
            "available": bool(now)}


# ── Scan health ─────────────────────────────────────────────────────────────

def scan_health(conn: sqlite3.Connection, run_id: int) -> dict[str, Any]:
    return timeseries.scan_health(conn, run_id)


def build(conn: sqlite3.Connection, run: sqlite3.Row) -> dict[str, Any]:
    project_id = run["project_id"]
    previous = None
    if run["prev_run_id"]:
        previous = conn.execute("SELECT * FROM runs WHERE id = ?",
                                (run["prev_run_id"],)).fetchone()
    if previous is None and run["started_at"]:
        previous = conn.execute(
            "SELECT * FROM runs WHERE project_id = ? AND duplicate_of IS NULL "
            "AND started_at < ? ORDER BY started_at DESC, id DESC LIMIT 1",
            (project_id, run["started_at"])).fetchone()

    facts = _host_facts(conn, run["id"], project_id)
    return {
        "run": {"id": run["id"], "label": run["label"] or run["run_key"],
                "started_at": run["started_at"]},
        "previous_run": (None if previous is None else
                         {"id": previous["id"],
                          "label": previous["label"] or previous["run_key"],
                          "started_at": previous["started_at"]}),
        "age": finding_age(conn, project_id),
        "scan_health": scan_health(conn, run["id"]),
        "radar": {
            "current": radar(conn, run["id"]),
            "previous": radar(conn, previous["id"]) if previous is not None else None,
        },
        "flow": flow(conn, project_id, run, previous),
        "treemap": treemap(facts),
        "bubble": bubble(facts),
        "ports": ports(conn, run["id"], previous["id"] if previous is not None else None),
    }
