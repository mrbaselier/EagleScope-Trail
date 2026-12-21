"""How much of a scan can be trusted, from what the scan actually collected.

Each check is a plain question with a threshold, so the result can be argued
with: "answered: 94% of endpoints, need 90%". Nothing here changes a score. It
tells the reader whether the score is worth reading.
"""
from __future__ import annotations

import sqlite3
from typing import Any

from eaglescope.query import products

# (key, label, threshold, why it matters)
CHECKS = [
    ("answered", "Endpoints answered", 0.90,
     "A silent endpoint cannot be scored for content, headers or software."),
    ("resolved", "Hostnames resolved to an address", 0.90,
     "Without an address the scan cannot tell shared hosting from a dedicated server."),
    ("titled", "Pages with a title", 0.50,
     "Titles identify what a page is. Many non-web services have none, so this is a soft check."),
    ("software", "Endpoints with software evidence", 0.50,
     "Product searches and product watches only see endpoints with software evidence. Older runs have none."),
]


def assess(conn: sqlite3.Connection, run: sqlite3.Row) -> dict[str, Any]:
    run_id = run["id"]
    total = conn.execute("SELECT COUNT(*) FROM endpoints WHERE run_id = ?",
                         (run_id,)).fetchone()[0]
    if total == 0:
        return {"checks": [], "passed": 0, "total": 0, "grade": "none",
                "endpoints": 0, "notes": ["No endpoints in this run."]}

    def share(sql: str) -> float:
        return conn.execute(sql, (run_id,)).fetchone()[0] / total

    values = {
        "answered": share("SELECT COUNT(*) FROM endpoints WHERE run_id = ? "
                          "AND status_code IS NOT NULL AND status_code > 0"),
        "resolved": share("SELECT COUNT(*) FROM endpoints WHERE run_id = ? "
                          "AND host_ip IS NOT NULL AND host_ip != ''"),
        "titled": share("SELECT COUNT(*) FROM endpoints WHERE run_id = ? "
                        "AND title IS NOT NULL AND title != ''"),
        "software": products.coverage(conn, run_id)["with_software"] / total,
    }

    checks = []
    for key, label, threshold, why in CHECKS:
        value = values[key]
        checks.append({
            "key": key, "label": label, "value": round(value, 3),
            "threshold": threshold, "passed": value >= threshold,
            "why": why,
        })

    incomplete = bool(run["incomplete"]) if "incomplete" in run.keys() else False
    checks.append({
        "key": "complete", "label": "Scan finished completely",
        "value": 0.0 if incomplete else 1.0, "threshold": 1.0,
        "passed": not incomplete,
        "why": "A truncated scan reads as an improvement when compared with the next one.",
    })

    passed = sum(1 for c in checks if c["passed"])
    share_passed = passed / len(checks)
    grade = "good" if share_passed >= 0.85 else "fair" if share_passed >= 0.6 else "poor"
    return {"checks": checks, "passed": passed, "total": len(checks),
            "grade": grade, "endpoints": total}
