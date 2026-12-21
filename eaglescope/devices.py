"""Devices: one row per host, with its services, its type and its product.

Built from data the scan already stored: the endpoints (web services, panels, risk), and the
open ports kept per run (`open_ports`, every host:port the port scan found). Nothing here sends traffic.

A host's TYPE is the highest-priority kind among its services and its recognised panel. A product is
only named when a panel fingerprint recognised it: a device we cannot name stays "unidentified", never
guessed from the port number.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from eaglescope.config import DEFAULT_CONFIG_DIR


@lru_cache(maxsize=4)
def _rules(path: str) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return {
        "kinds": data.get("kinds") or {},
        "panel_groups": data.get("panel_groups") or {},
        "ports": {int(k): v for k, v in (data.get("ports") or {}).items()},
    }


def rules() -> dict[str, Any]:
    base = os.environ.get("EAGLESCOPE_CONFIG_DIR") or str(DEFAULT_CONFIG_DIR)
    return _rules(str(Path(base) / "devices.yaml"))


def kind_labels() -> dict[str, str]:
    return {k: v.get("label", k) for k, v in rules()["kinds"].items()}


def _priority(kind: str) -> int:
    return int(rules()["kinds"].get(kind, {}).get("priority", 99))


def build_devices(conn, run_id: int) -> dict[str, Any]:
    """Every host of the run as a device, worst risk first, plus the counts per type."""
    r = rules()
    hosts: dict[str, dict[str, Any]] = {}

    def entry(name: str) -> dict[str, Any]:
        return hosts.setdefault(name, {
            "host": name, "ips": set(), "panel_product": None, "panel_group": None,
            "title": None, "risk": 0, "webserver": None, "web_ports": set(), "ports": {},
        })

    for row in conn.execute(
            "SELECT host, port, host_ip, panel_product, panel_group, title, webserver_family, "
            "risk_score FROM endpoints WHERE run_id = ?", (run_id,)):
        name = (row["host"] or "").strip().lower()
        if not name:
            continue
        d = entry(name)
        if row["host_ip"]:
            d["ips"].add(row["host_ip"].strip())
        if row["port"] is not None:
            d["web_ports"].add(int(row["port"]))
        d["panel_product"] = d["panel_product"] or row["panel_product"]
        d["panel_group"] = d["panel_group"] or row["panel_group"]
        d["title"] = d["title"] or row["title"]
        d["webserver"] = d["webserver"] or row["webserver_family"]
        d["risk"] = max(d["risk"], row["risk_score"] or 0)

    open_count = 0
    for row in conn.execute("SELECT host, port FROM open_ports WHERE run_id = ?", (run_id,)):
        name = (row["host"] or "").strip().lower()
        if name:
            entry(name)["ports"][int(row["port"])] = True
            open_count += 1

    devices = []
    for name, d in hosts.items():
        services = []
        candidates: set[str] = set()
        for port in sorted(set(d["ports"]) | d["web_ports"]):
            web = port in d["web_ports"]
            known = r["ports"].get(port)
            if web:
                services.append({"port": port, "service": "Web", "kind": "web", "web": True})
                candidates.add("web")
            elif known:
                services.append({"port": port, "service": known["service"], "kind": known["kind"], "web": False})
                candidates.add(known["kind"])
            else:
                services.append({"port": port, "service": f"port {port}", "kind": "other", "web": False})
        if d["panel_group"]:
            kind = r["panel_groups"].get(d["panel_group"])
            if kind:
                candidates.add(kind)
        kind = min(candidates, key=_priority) if candidates else "other"
        devices.append({
            "host": name,
            "ip": ", ".join(sorted(d["ips"])) or None,
            "kind": kind,
            "kind_label": r["kinds"].get(kind, {}).get("label", kind),
            "product": d["panel_product"],
            "identified": bool(d["panel_product"]),
            "title": d["title"],
            "webserver": d["webserver"],
            "web_endpoints": len(d["web_ports"]),
            "services": services,
            "non_web_services": sum(1 for s in services if not s["web"]),
            "risk": d["risk"],
        })
    devices.sort(key=lambda x: (-x["risk"], x["host"]))
    counts: dict[str, int] = {}
    for dev in devices:
        counts[dev["kind"]] = counts.get(dev["kind"], 0) + 1
    return {
        "devices": devices,
        "kinds": counts,
        "total": len(devices),
        # Runs from before open ports were kept have none. Say so instead of implying no services exist.
        "port_data": open_count > 0,
    }
