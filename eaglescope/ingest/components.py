"""Turn component evidence into one row per product per endpoint.

Sources disagree about names: a Server header says "Apache/2.4.49", httpx says
"Apache HTTP Server:2.4.49", a script name says "jquery-3.5.1.min.js". Each
is one product, so this module merges them. Aliases come from
config/components.yaml. Merging is by product and version, and the sources are
kept so the screen can show where each row came from.

Used for every run, scan or upload. An upload has no sidecar, so it still gets
the httpx-tech rows.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

# Higher rank wins the row's kind and display name. Stronger evidence first.
_SOURCE_RANK = {"response-header": 5, "html-meta": 4, "script-src": 4, "cookie": 3,
                "probe": 6, "httpx-tech": 2}


@dataclass
class Row:
    host: str
    port: int
    kind: str
    name: str
    version: str
    sources: set
    evidence: str


def _source_key(source: str) -> str:
    return "probe" if source.startswith("probe:") else source


@lru_cache(maxsize=4)
def _aliases(config_dir: str) -> dict[str, str]:
    raw = yaml.safe_load((Path(config_dir) / "components.yaml").read_text(encoding="utf-8")) or {}
    out: dict[str, str] = {}
    for canonical, alternates in (raw.get("aliases") or {}).items():
        out[canonical.lower()] = canonical
        for alt in alternates or []:
            out[str(alt).lower()] = canonical
    return out


def canonical_name(name: str, aliases: dict[str, str]) -> str:
    key = re.sub(r"\s+", " ", name.strip()).lower()
    return aliases.get(key, name.strip())


def _clean_version(version: str) -> str:
    # "2.4.49 (Debian)" and "2.4.49" are the same version; "^4.17.21" stays a range.
    version = re.sub(r"\s*\(.*?\)\s*", " ", str(version)).strip()
    return version


def build_rows(records: list[dict], components: list[dict], config_dir: Path) -> list[Row]:
    """One merged row per (host, port, product, version).

    `records` are the normalised endpoint records (they carry httpx's `tech`
    list). `components` are the raw rows from the scan's sidecar. Both are merged
    into the same set, so a product seen by httpx and by a header is one row.
    """
    aliases = _aliases(str(config_dir))
    merged: dict[tuple, Row] = {}

    def add(host: str, port: int, kind: str, name: str, version: str,
            source: str, evidence: str) -> None:
        if not host or not name or port is None:
            return
        canon = canonical_name(name, aliases)
        ver = _clean_version(version)
        key = (host.lower(), int(port), canon.lower(), ver)
        row = merged.get(key)
        if row is None:
            row = merged[key] = Row(host.lower(), int(port), kind, canon, ver, set(), "")
        # The strongest source decides the kind. Compare before adding this one.
        if kind and _rank(_source_key(source)) > _rank(_row_source(row)):
            row.kind = kind
        row.sources.add(_source_key(source))
        if not row.evidence and evidence:
            row.evidence = evidence[:200]

    for rec in records:
        host = rec.get("host") or ""
        for entry in rec.get("tech") or []:
            name, _, version = str(entry).rpartition(":")
            if not name or not re.match(r"^\d", version):
                name, version = str(entry), ""
            add(host, rec.get("port"), "technology", name, version, "httpx-tech", str(entry))

    for comp in components:
        add(comp.get("host", ""), comp.get("port"), comp.get("kind", ""),
            comp.get("name", ""), comp.get("version", ""), comp.get("source", ""),
            comp.get("evidence", ""))
    return _absorb_unversioned(list(merged.values()))


def _absorb_unversioned(rows: list[Row]) -> list[Row]:
    """A bare mention ("PHP" from a cookie) is the same product as a versioned
    one on the same endpoint ("PHP 7.4.3" from a header). When an endpoint has
    exactly one version for a product, the bare row's sources move onto it and
    the bare row goes. With two or more versions the bare row stays, since
    there is no telling which one it means."""
    versions: dict[tuple, set[str]] = {}
    for row in rows:
        versions.setdefault((row.host, row.port, row.name.lower()), set()).add(row.version)
    out: list[Row] = []
    for row in rows:
        group = versions[(row.host, row.port, row.name.lower())]
        if row.version == "" and len(group - {""}) == 1:
            target_version = next(iter(group - {""}))
            for other in rows:
                if (other.host, other.port, other.name.lower(), other.version) == (
                        row.host, row.port, row.name.lower(), target_version):
                    other.sources |= row.sources
                    other.evidence = other.evidence or row.evidence
            continue
        out.append(row)
    return out


def _rank(source: str) -> int:
    return _SOURCE_RANK.get(source, 0)


def _row_source(row: Row) -> str:
    best = ""
    for source in row.sources:
        if _rank(source) > _rank(best):
            best = source
    return best
