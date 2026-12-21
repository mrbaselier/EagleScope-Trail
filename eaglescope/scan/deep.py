"""OPT-IN ACTIVE fingerprinting: a few published files, one GET each.

Every probe here is a request the target receives. The scan only runs this
when the person ticks "Deep fingerprint (active)" on the scan page. The probe
list is config/deep_probes.yaml, and the list is deliberately short.

Each endpoint gets one GET per probe path. Redirects are not followed, and
the reply is read only up to a size limit. Nothing is saved except the
version or dependency names that were read.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

import yaml

from eaglescope.scan.evidence import Component

READ_LIMIT = 256 * 1024
MAX_DEPENDENCIES = 300
_USER_AGENT = "EagleScope"

# (status, body) on any answer; None when the request failed outright.
Fetch = Callable[[str], "tuple[int, str] | None"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - urllib hook
        return None


# Certificates are not checked, the same as httpx's default. A target with a
# self-signed or expired certificate is still a target, and the point of the
# scan is to see what it serves.
_TLS = ssl.create_default_context()
_TLS.check_hostname = False
_TLS.verify_mode = ssl.CERT_NONE

_OPENER = urllib.request.build_opener(
    _NoRedirect(),
    urllib.request.HTTPSHandler(context=_TLS),
)


def fetch_once(url: str, timeout: int = 10) -> tuple[int, str] | None:
    """One GET, no redirects, body read to READ_LIMIT. Errors return None."""
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            return response.status, response.read(READ_LIMIT).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, OSError, ValueError):
        return None


def load_probes(config_dir: Path) -> list[dict]:
    raw = yaml.safe_load((config_dir / "deep_probes.yaml").read_text(encoding="utf-8")) or {}
    probes = []
    for probe in raw.get("probes") or []:
        item = dict(probe)
        if item.get("pattern"):
            item["_re"] = re.compile(item["pattern"])
        probes.append(item)
    return probes


def _npm(body: str, source: str, evidence: str) -> list[Component]:
    try:
        data = json.loads(body)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out: list[Component] = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if len(out) >= MAX_DEPENDENCIES:
                return out
            out.append(Component(kind="library", name=str(name),
                                 version=str(spec).strip(), source=source,
                                 evidence=evidence))
    return out


def _composer(body: str, source: str, evidence: str) -> list[Component]:
    try:
        data = json.loads(body)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out: list[Component] = []
    for name, spec in (data.get("require") or {}).items():
        if len(out) >= MAX_DEPENDENCIES:
            break
        if str(name) == "php":
            out.append(Component(kind="language", name="PHP", version=str(spec),
                                 source=source, evidence=evidence))
        else:
            out.append(Component(kind="library", name=str(name), version=str(spec),
                                 source=source, evidence=evidence))
    return out


def probe_components(base_url: str, probes: list[dict], fetch: Fetch) -> list[Component]:
    """Run every probe against one endpoint's base URL."""
    out: list[Component] = []
    base = base_url.rstrip("/")
    for probe in probes:
        answer = fetch(base + probe["path"])
        if not answer:
            continue
        status, body = answer
        if status != 200 or not body:
            continue
        source = f"probe:{probe['path']}"
        if probe.get("format") == "npm":
            out += _npm(body, source, probe["path"])
        elif probe.get("format") == "composer":
            out += _composer(body, source, probe["path"])
        elif probe.get("_re") is not None:
            if probe.get("must_contain") and probe["must_contain"] not in body:
                continue
            m = probe["_re"].search(body)
            if m:
                out.append(Component(kind=probe.get("kind", "cms"), name=probe["name"],
                                     version=m.group("version"), source=source,
                                     evidence=m.group(0)[:200]))
    return out
