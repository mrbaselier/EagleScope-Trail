"""CISA Known Exploited Vulnerabilities (KEV), kept as a local copy, with NVD version ranges.

KEV lists CVEs that CISA has seen exploited in the wild. Each entry names a
vendor and a product and has no version ranges. NVD publishes the affected
versions for each CVE as CPE ranges. `sync` stores CISA's list and `ranges`
stores NVD's ranges for those CVEs. Ingest then matches each endpoint's
products against both, and says for each CVE whether the detected version is:

  affected      inside a range NVD marks vulnerable
  not_affected  NVD has ranges for this product, and the version is outside them
  unknown       no version detected, or NVD has no ranges for this product

Only `unknown` is a product-level claim, and the rules say so. `not_affected`
is left out of the findings.

Nothing here runs during a scan. Ingest reads the stored copies as plain data.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from eaglescope.query.versions import vkey, vprefix

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_KEY_ENV = "NVD_API_KEY"
_USER_AGENT = "EagleScope"
MAX_BYTES = 20 * 1024 * 1024
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Product names that say nothing about which product is meant.
_GENERIC = {"multipleproducts", "multiple", "various", "other", "others", "any", "all", "na"}
SUMMARY_LIMIT = 5

AFFECTED, NOT_AFFECTED, UNKNOWN = "affected", "not_affected", "unknown"


class KevError(ValueError):
    """The feed could not be fetched or read."""


def _norm(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def parse(text: str) -> dict[str, Any]:
    """Read a KEV JSON document. Entries without a valid CVE id are dropped."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise KevError("The KEV feed is not JSON.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise KevError("The KEV feed has no vulnerabilities list.")
    seen: dict[str, dict[str, Any]] = {}
    for item in data["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or "").strip().upper()
        if not _CVE.match(cve) or cve in seen:
            continue
        seen[cve] = {
            "cve_id": cve,
            "vendor": str(item.get("vendorProject") or "").strip(),
            "product": str(item.get("product") or "").strip(),
            "name": str(item.get("vulnerabilityName") or "").strip(),
            "date_added": str(item.get("dateAdded") or "")[:10],
            "due_date": str(item.get("dueDate") or "")[:10],
            "ransomware": str(item.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
        }
    if not seen:
        raise KevError("The KEV feed lists no valid CVEs.")
    return {
        "catalog_version": str(data.get("catalogVersion") or ""),
        "released": str(data.get("dateReleased") or ""),
        "entries": list(seen.values()),
    }


def fetch(url: str = FEED_URL, *, timeout: int = 30) -> str:
    """Download the feed. Only HTTPS, and only up to MAX_BYTES."""
    if not url.lower().startswith("https://"):
        raise KevError("The KEV feed must be fetched over HTTPS.")
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(MAX_BYTES + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise KevError(f"Could not download the KEV feed: {exc}") from exc
    if len(body) > MAX_BYTES:
        raise KevError("The KEV feed is larger than expected; refusing to read it.")
    return body.decode("utf-8", errors="replace")


def sync(conn: sqlite3.Connection, text: str, *, source: str) -> dict[str, Any]:
    """Replace the local catalogue with the entries in `text`, atomically."""
    feed = parse(text)
    synced_at = datetime.now(UTC).isoformat(timespec="seconds")
    rows = [
        (e["cve_id"], e["vendor"], e["product"], e["name"], e["date_added"],
         e["due_date"], 1 if e["ransomware"] else 0)
        for e in feed["entries"]
    ]
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM kev_catalog")
        conn.executemany(
            "INSERT INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, ransomware)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        conn.execute(
            "INSERT INTO kev_sync (id, catalog_version, released, count, source, synced_at)"
            " VALUES (1, ?, ?, ?, ?, ?)"
            " ON CONFLICT(id) DO UPDATE SET catalog_version = excluded.catalog_version,"
            " released = excluded.released, count = excluded.count,"
            " source = excluded.source, synced_at = excluded.synced_at",
            (feed["catalog_version"], feed["released"], len(rows), source, synced_at))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return {"count": len(rows), "catalog_version": feed["catalog_version"],
            "released": feed["released"], "source": source, "synced_at": synced_at}


def status(conn: sqlite3.Connection) -> dict[str, Any] | None:
    row = conn.execute("SELECT catalog_version, released, count, source, synced_at"
                       " FROM kev_sync WHERE id = 1").fetchone()
    if row is None:
        return None
    return dict(zip(("catalog_version", "released", "count", "source", "synced_at"), row, strict=True))


# ── NVD version ranges ──────────────────────────────────────────────────────

def _cpe_parts(criteria: str) -> tuple[str, str, str]:
    """cpe:2.3:a:vendor:product:version:... -> (vendor, product, version)."""
    parts = str(criteria).split(":")
    if len(parts) < 6:
        return "", "", ""
    return parts[3].lower(), parts[4].lower(), parts[5]


def nvd_rows(cve_json: dict[str, Any]) -> list[dict[str, Any]]:
    """The vulnerable CPE entries of one NVD CVE record, as plain rows."""
    rows: list[dict[str, Any]] = []
    for config in cve_json.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                vendor, product, version = _cpe_parts(match.get("criteria", ""))
                if not product:
                    continue
                ranged = any(match.get(k) for k in (
                    "versionStartIncluding", "versionStartExcluding",
                    "versionEndIncluding", "versionEndExcluding"))
                row = {
                    "vendor": vendor, "product": product,
                    "exact_version": "", "start_incl": match.get("versionStartIncluding", "") or "",
                    "start_excl": match.get("versionStartExcluding", "") or "",
                    "end_incl": match.get("versionEndIncluding", "") or "",
                    "end_excl": match.get("versionEndExcluding", "") or "",
                    "any_version": 0,
                }
                if not ranged:
                    if version == "*":
                        row["any_version"] = 1
                    elif version in ("", "-"):
                        continue  # no version at all: nothing to compare against
                    else:
                        row["exact_version"] = version
                rows.append(row)
    return rows


def nvd_fetch(cve_id: str, *, api_key: str | None = None, timeout: int = 30,
              attempts: int = 4, sleeper: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """One CVE from NVD's API. Retries politely on rate limits and server errors."""
    url = f"{NVD_URL}?cveId={cve_id}"
    headers = {"User-Agent": _USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    last = "no response"
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read(MAX_BYTES + 1).decode("utf-8", errors="replace"))
            return data
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
            if exc.code not in (403, 429, 500, 503):
                break
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last = str(exc)
        sleeper(min(60.0, 6.0 * (2 ** attempt)))
    raise KevError(f"NVD did not answer for {cve_id}: {last}")


def sync_ranges(conn: sqlite3.Connection, *, api_key: str | None = None,
                refresh: bool = False, limit: int | None = None,
                cves: list[str] | None = None,
                fetch: Callable[..., dict[str, Any]] = nvd_fetch,
                sleeper: Callable[[float], None] = time.sleep,
                progress: Callable[[str], None] = lambda _msg: None) -> dict[str, int]:
    """Look up each KEV CVE in NVD and store its vulnerable ranges.

    Resumable: CVEs already stored are skipped unless `refresh`. NVD allows
    5 requests per 30 seconds without a key, and 50 with one, so the pause
    between requests depends on whether a key is set.
    """
    done = {r[0] for r in conn.execute("SELECT cve_id FROM kev_nvd")}
    todo = [r[0] for r in conn.execute("SELECT cve_id FROM kev_catalog ORDER BY cve_id")]
    if cves is not None:
        # Named CVEs go first, in the order given, so a trial can target what matters.
        wanted = [c.upper() for c in cves]
        todo = [c for c in wanted if c in set(todo)]
    if not refresh:
        todo = [c for c in todo if c not in done]
    if limit is not None:
        todo = todo[:limit]
    pause = 0.7 if api_key else 6.5
    counts = {"looked_up": 0, "with_ranges": 0, "not_found": 0, "failed": 0}
    for index, cve in enumerate(todo):
        if index:
            sleeper(pause)
        try:
            payload = fetch(cve, api_key=api_key, sleeper=sleeper)
        except KevError as exc:
            counts["failed"] += 1
            progress(f"  {cve}: {exc}")
            continue
        vulns = payload.get("vulnerabilities") or []
        rows = nvd_rows(vulns[0].get("cve", {})) if vulns else []
        fetched_at = datetime.now(UTC).isoformat(timespec="seconds")
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM kev_ranges WHERE cve_id = ?", (cve,))
            conn.executemany(
                "INSERT INTO kev_ranges (cve_id, vendor, product, exact_version, start_incl,"
                " start_excl, end_incl, end_excl, any_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(cve, r["vendor"], r["product"], r["exact_version"], r["start_incl"],
                  r["start_excl"], r["end_incl"], r["end_excl"], r["any_version"]) for r in rows])
            conn.execute(
                "INSERT INTO kev_nvd (cve_id, fetched_at, status, row_count) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(cve_id) DO UPDATE SET fetched_at = excluded.fetched_at,"
                " status = excluded.status, row_count = excluded.row_count",
                (cve, fetched_at, "ok" if vulns else "not_found", len(rows)))
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        counts["looked_up"] += 1
        if not vulns:
            counts["not_found"] += 1
        elif rows:
            counts["with_ranges"] += 1
    return counts


def ranges_status(conn: sqlite3.Connection) -> dict[str, int]:
    looked = conn.execute("SELECT COUNT(*) FROM kev_nvd").fetchone()[0]
    listed = conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]
    with_rows = conn.execute("SELECT COUNT(DISTINCT cve_id) FROM kev_ranges").fetchone()[0]
    return {"listed": listed, "looked_up": looked, "with_ranges": with_rows}


# ── Matching ────────────────────────────────────────────────────────────────

def load_aliases(config_dir: Any) -> dict[str, list[str]]:
    """detected name -> the KEV product names it should reach (config/kev_products.yaml)."""
    from pathlib import Path

    import yaml

    path = Path(config_dir) / "kev_products.yaml"
    if not path.exists():
        return {}
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out: dict[str, list[str]] = {}
    for item in raw.get("aliases") or []:
        detected = str(item.get("detected") or "").strip()
        if detected:
            out.setdefault(detected, []).extend(str(k) for k in item.get("kev") or [])
    return out


def load_index(conn: sqlite3.Connection, config_dir: Any = None) -> dict[str, Any]:
    """Everything ingest needs from the KEV tables, as plain data.

    `products` maps a normalised product key to the KEV entries for it. A key is
    the product name alone, or the vendor and product run together, so "PHP
    Group" + "PHP" and a detected "PHP" reach the same entry. Matching is exact:
    "Jenkins" does not reach "Jenkins Command Line Interface", because a loose
    match would also reach unrelated products.

    `ranges` maps a CVE to its vulnerable NVD rows, for the version check.

    `config_dir` adds the aliases in config/kev_products.yaml: a detected name
    reaches the KEV entries listed under it, as if they had that name.
    """
    products: dict[str, list[dict[str, Any]]] = {}
    by_product: dict[str, list[dict[str, Any]]] = {}
    for cve, vendor, product, name, date_added, ransomware in conn.execute(
            "SELECT cve_id, vendor, product, name, date_added, ransomware FROM kev_catalog"):
        entry = {"cve_id": cve, "name": name, "date_added": date_added,
                 "ransomware": bool(ransomware), "product": product}
        keys = set()
        if _norm(product) and _norm(product) not in _GENERIC:
            keys.add(_norm(product))
            by_product.setdefault(_norm(product), []).append(entry)
        if _norm(vendor + product):
            keys.add(_norm(vendor + product))
        for key in keys:
            products.setdefault(key, []).append(entry)
    aliases = load_aliases(config_dir) if config_dir else {}
    for detected, kev_names in aliases.items():
        reached: dict[str, dict[str, Any]] = {}
        for kev_name in kev_names:
            for entry in by_product.get(_norm(kev_name), []):
                reached.setdefault(entry["cve_id"], entry)
        for entry in reached.values():
            bucket = products.setdefault(_norm(detected), [])
            if all(e["cve_id"] != entry["cve_id"] for e in bucket):
                bucket.append(entry)
    ranges: dict[str, list[dict[str, Any]]] = {}
    for row in conn.execute(
            "SELECT cve_id, vendor, product, exact_version, start_incl, start_excl,"
            " end_incl, end_excl, any_version FROM kev_ranges"):
        ranges.setdefault(row[0], []).append({
            "vendor": row[1], "product": row[2], "exact_version": row[3],
            "start_incl": row[4], "start_excl": row[5], "end_incl": row[6],
            "end_excl": row[7], "any_version": bool(row[8])})
    return {"products": products, "ranges": ranges}


def _in_range(row: dict[str, Any], version: str) -> bool:
    if row["any_version"]:
        return True
    if row["exact_version"]:
        return vprefix(version) == vprefix(row["exact_version"])
    v = vkey(version)
    below = (row["start_incl"] and v < vkey(row["start_incl"])
             or row["start_excl"] and v <= vkey(row["start_excl"]))
    above = (row["end_incl"] and v > vkey(row["end_incl"])
             or row["end_excl"] and v >= vkey(row["end_excl"]))
    return not (below or above)


def version_status(rows: list[dict[str, Any]], version: str) -> str:
    """Whether `version` of a product is affected, judged by NVD's rows for it."""
    if not rows or not version or not any(ch.isdigit() for ch in version):
        return UNKNOWN
    if any(_in_range(r, version) for r in rows):
        return AFFECTED
    return NOT_AFFECTED


def _detected(record: dict[str, Any],
              components: Iterable[tuple[str, str]] = ()) -> dict[str, str]:
    """Each detected product key, with its version when one was detected.

    `components` are the endpoint's (name, version) rows from the component
    table: passive headers, and the deep probes when a scan ran them. They are
    the same rows the product view shows, so the two cannot disagree.
    """
    found: dict[str, str] = {}

    def add(name: Any, version: str = "") -> None:
        key = _norm(name)
        if key and (key not in found or (version and not found[key])):
            found[key] = version or ""

    for name, version in components:
        add(name, str(version or ""))
    versions = record.get("tech_versions") or {}
    for name in record.get("tech_names") or []:
        add(name, str(versions.get(name, "") or ""))
    if record.get("webserver_family"):
        add(record["webserver_family"], str(record.get("webserver_version") or ""))
    for cpe in record.get("cpe_products") or []:
        vendor, _, product = str(cpe).partition(":")
        add(product)
        add(vendor + product)
    return found


def derive(record: dict[str, Any], index: dict[str, Any],
           components: Iterable[tuple[str, str]] = ()) -> None:
    """Set the kev_* fields the rules read. An empty index sets zeroes."""
    products = index.get("products") or {}
    ranges = index.get("ranges") or {}
    detected = _detected(record, components)

    # For each CVE: the entry it matched, and the status from every matching key.
    entries: dict[str, dict[str, Any]] = {}
    statuses: dict[str, set[str]] = {}
    for key, version in detected.items():
        for entry in products.get(key, []):
            cve = entry["cve_id"]
            entries.setdefault(cve, entry)
            rows = [r for r in ranges.get(cve, [])
                    if key in (_norm(r["product"]), _norm(r["vendor"] + r["product"]))]
            statuses.setdefault(cve, set()).add(version_status(rows, version))

    def verdict(cve: str) -> str:
        found = statuses[cve]
        if AFFECTED in found:
            return AFFECTED
        if UNKNOWN in found:
            return UNKNOWN
        return NOT_AFFECTED

    by_date = lambda e: (e["date_added"], e["cve_id"])  # noqa: E731
    affected = sorted((entries[c] for c in entries if verdict(c) == AFFECTED), key=by_date, reverse=True)
    unverified = sorted((entries[c] for c in entries if verdict(c) == UNKNOWN), key=by_date, reverse=True)
    out_of_range = sum(1 for c in entries if verdict(c) == NOT_AFFECTED)

    record["kev_affected"] = [e["cve_id"] for e in affected]
    record["kev_affected_count"] = len(affected)
    record["kev_unverified_count"] = len(unverified)
    record["kev_out_of_range"] = out_of_range
    included = affected + unverified
    record["kev_cves"] = [e["cve_id"] for e in included]
    record["kev_count"] = len(included)
    # The product-only rules read this: only matches whose version was not checked.
    record["kev_grade"] = ("ransomware" if any(e["ransomware"] for e in unverified)
                           else "listed" if unverified else "")

    parts = [f"{e['cve_id']} ({e['name'] or e['product']}, in a vulnerable range)" for e in affected]
    parts += [f"{e['cve_id']} ({e['name'] or e['product']}, version not checked)" for e in unverified]
    shown = parts[:SUMMARY_LIMIT]
    more = len(parts) - len(shown)
    summary = "; ".join(shown) + (f"; and {more} more" if more > 0 else "")
    if out_of_range:
        summary += (f". {out_of_range} more listed CVE(s) cover other versions of this "
                    f"product and are not counted") if summary else ""
    record["kev_summary"] = summary
