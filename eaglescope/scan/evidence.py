"""Passive component detection from responses a scan has already received.

Nothing here sends a request. httpx stores the raw request and response for
every endpoint (`-sr`). This module reads those bytes: headers, Set-Cookie
names, and the start of the HTML body. The rules live in config/components.yaml,
so detection changes are data changes.

Output is raw. Each component is one (kind, name, version, source) with the
evidence that produced it. Merging duplicates across sources is ingest's job
(see ingest/components.py), so the same product seen two ways is one row.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# A response body is only read this far. Everything a generator tag or a
# library include needs sits in the first part of the document.
BODY_LIMIT = 512 * 1024

_STATUS_LINE = re.compile(r"(?m)^HTTP/\d(?:\.\d)?\s+\d{3}")


@dataclass(frozen=True)
class Component:
    kind: str
    name: str
    version: str
    source: str
    evidence: str = ""


@dataclass
class Rules:
    headers: list[dict] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    meta_generator: re.Pattern | None = None
    meta_kind: str = "cms"
    scripts: list[dict] = field(default_factory=list)


def load_rules(config_dir: Path) -> Rules:
    raw = yaml.safe_load((config_dir / "components.yaml").read_text(encoding="utf-8")) or {}
    rules = Rules()
    for rule in raw.get("headers") or []:
        rules.headers.append(_compile(rule, "pattern"))
    for rule in raw.get("cookies") or []:
        rules.cookies.append(_compile(rule, "name"))
    meta = raw.get("meta_generator") or {}
    if meta.get("pattern"):
        rules.meta_generator = re.compile(meta["pattern"], re.IGNORECASE)
        rules.meta_kind = meta.get("kind", "cms")
    for rule in raw.get("scripts") or []:
        rules.scripts.append(_compile(rule, "pattern"))
    return rules


def _compile(rule: dict, key: str) -> dict:
    out = dict(rule)
    if rule.get(key):
        out["_re"] = re.compile(rule[key], re.IGNORECASE)
    return out


# ── reading the stored response ─────────────────────────────────────────────

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def page_title(body: str) -> str:
    """The <title> of an HTML document, whitespace collapsed, or "" if none."""
    match = _TITLE.search(body or "")
    return " ".join(match.group(1).split())[:200] if match else ""


def parse_stored_response(raw: str) -> tuple[list[tuple[str, str]], str]:
    """Headers and body of the LAST response in an httpx `-sr` file.

    The file holds the request followed by the response (and by any redirect
    responses before it). The final response is the one the endpoint gave.
    """
    text = raw.replace("\r\n", "\n")
    starts = [m.start() for m in _STATUS_LINE.finditer(text)]
    if not starts:
        return [], ""
    start = starts[-1]
    block = text[start:]
    head, _, body = block.partition("\n\n")
    headers: list[tuple[str, str]] = []
    for line in head.split("\n")[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip().lower(), value.strip()))
    return headers, body[:BODY_LIMIT]


def _split_name_version(text: str) -> tuple[str, str]:
    """`Apache HTTP Server:2.4.49`, `PHP/7.4.3`, `jQuery 3.5.1` -> (name, version)."""
    text = text.strip()
    m = re.match(r"^(.*?)[:/ ]\s*v?(\d[\w.]*)$", text)
    if m:
        return m.group(1).strip(), m.group(2)
    return text, ""


def _component_from_match(rule: dict, match: re.Match, kind: str, source: str,
                          evidence: str) -> Component | None:
    if rule.get("literal"):
        name = rule["literal"]
        version = ""
    else:
        name = (match.groupdict().get("name") or "").strip()
        version = (match.groupdict().get("version") or "").strip()
    if not name:
        return None
    return Component(kind=rule.get("kind", kind), name=name, version=version,
                     source=source, evidence=evidence[:200])


def response_components(headers: list[tuple[str, str]], body: str,
                        rules: Rules) -> list[Component]:
    found: list[Component] = []
    seen: set[tuple[str, str, str]] = set()

    def keep(comp: Component | None) -> None:
        if comp is None:
            return
        key = (comp.kind, comp.name.lower(), comp.version)
        if key not in seen:
            seen.add(key)
            found.append(comp)

    for header, value in headers:
        for rule in rules.headers:
            if rule["header"] != header:
                continue
            if rule.get("version_from_value"):
                keep(Component(kind=rule.get("kind", "framework"), name=rule["literal"],
                               version=value.strip(), source="response-header",
                               evidence=f"{header}: {value}"[:200]))
                continue
            match = rule["_re"].search(value) if rule.get("_re") else None
            if rule.get("_re") is None or match:
                keep(_component_from_match(rule, match, rule.get("kind", ""),
                                           "response-header", f"{header}: {value}"))

    cookie_names = {
        re.split(r"=", value, maxsplit=1)[0].strip()
        for header, value in headers if header == "set-cookie"
    }
    for cookie in sorted(cookie_names):
        for rule in rules.cookies:
            if rule["_re"].search(cookie):
                keep(_component_from_match(rule, re.match(".*", cookie), "", "cookie",
                                           f"cookie {cookie}"))

    if body and rules.meta_generator:
        for m in rules.meta_generator.finditer(body):
            name, version = _split_name_version(m.group(1))
            keep(Component(kind=rules.meta_kind, name=name, version=version,
                           source="html-meta", evidence=m.group(0)[:200]))

    for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)", body or "", re.IGNORECASE):
        for rule in rules.scripts:
            m = rule["_re"].search(src.rsplit("/", 1)[-1])
            if m:
                keep(_component_from_match(rule, m, "library", "script-src", src))
    return found


# ── Technology strings from httpx's own detection ───────────────────────────

def tech_components(tech: list[str]) -> list[Component]:
    out = []
    for entry in tech:
        name, version = _split_name_version(str(entry))
        if name:
            out.append(Component(kind="technology", name=name, version=version,
                                 source="httpx-tech", evidence=str(entry)))
    return out
