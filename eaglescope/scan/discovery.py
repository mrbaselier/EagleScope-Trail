"""Passive discovery of addresses and names the scan was not given.

Two methods, both run before probing so anything they find is probed in the
same scan:

* **Neighbour reverse DNS.** For each /24 that holds a known address, ask DNS
  for the reverse name of every other address in that /24. Forgotten services
  often sit next to known ones. This sends DNS queries only, never packets to
  the neighbour itself.
* **Shodan InternetDB.** A free, keyless lookup of what Shodan has already
  seen on one of *your* addresses (open ports, hostnames, known CVEs). It
  sends those addresses to Shodan, so it is opt-in and off by default.

Consent rule: a neighbour address belongs to someone else until shown
otherwise, so it is never probed. Only a neighbour's *name* is probed, and only
when that name sits under one of the scan's own domains. Everything else is
recorded and shown, not scanned.

Duplicates: every candidate is a plain string set, normalised by
`normalise_name`, and an address already known is never queried again.
"""
from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable

# Total reverse-DNS queries the neighbour sweep may make in one scan. A /24 is
# 254 queries, so this covers about 16 busy blocks. Blocks with the most known
# addresses are taken first.
NEIGHBOUR_QUERY_LIMIT = 4096

# Shodan InternetDB lookups per scan. One per known address, so this bounds how
# many of your addresses leave the building in a single run.
SHODAN_LOOKUP_LIMIT = 500

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
_USER_AGENT = "EagleScope"


class DiscoveryError(Exception):
    """A lookup failed in a way worth retrying or reporting."""


def normalise_name(name: str) -> str:
    return str(name).strip().rstrip(".").lower()


def in_scope(name: str, domains: Iterable[str]) -> bool:
    """True when `name` is one of `domains` or sits under one of them."""
    name = normalise_name(name)
    for domain in domains:
        d = normalise_name(domain)
        if d and (name == d or name.endswith("." + d)):
            return True
    return False


def _ipv4_block(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    return str(ipaddress.ip_network(f"{addr}/24", strict=False))


def neighbour_candidates(known: Iterable[str], limit: int = NEIGHBOUR_QUERY_LIMIT) -> list[str]:
    """IPv4 addresses in the /24s around `known` that are not themselves known.

    Blocks are taken busiest first (most known addresses), then by address, so
    the result is deterministic and the cap spends its queries where a
    neighbour is most likely to be a real host. The network and broadcast
    addresses are skipped.
    """
    known_set: set[str] = set()
    counts: dict[str, int] = {}
    for ip in known:
        try:
            canonical = ipaddress.ip_address(ip).compressed
        except ValueError:
            continue
        known_set.add(canonical)
        block = _ipv4_block(canonical)
        if block:
            counts[block] = counts.get(block, 0) + 1

    out: list[str] = []
    for block in sorted(counts, key=lambda b: (-counts[b], b)):
        for host in ipaddress.ip_network(block).hosts():
            text = str(host)
            if text in known_set:
                continue
            out.append(text)
            if len(out) >= limit:
                return out
    return out


def internetdb_lookup(ip: str, *, fetch: Callable[[str], str | None] | None = None,
                      timeout: int = 10) -> dict | None:
    """What InternetDB knows about one address, or None when it knows nothing.

    `fetch(url)` returns the response body, or None for a 404 ("not indexed").
    It is injectable so tests never touch the network. Raises `DiscoveryError`
    on any other failure. The address is validated before it goes into a URL.
    """
    try:
        canonical = ipaddress.ip_address(ip).compressed
    except ValueError as exc:
        raise DiscoveryError(f"not an IP address: {ip!r}") from exc
    url = INTERNETDB_URL.format(ip=canonical)
    body = (fetch or _http_get)(url)
    if body is None:
        return None
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise DiscoveryError(f"InternetDB returned something that is not JSON for {canonical}") from exc
    if not isinstance(data, dict):
        raise DiscoveryError(f"InternetDB returned an unexpected shape for {canonical}")
    return {
        "ports": sorted({int(p) for p in data.get("ports") or [] if str(p).isdigit()}),
        "hostnames": sorted({normalise_name(h) for h in data.get("hostnames") or [] if h}),
        "vulns": sorted({str(v) for v in data.get("vulns") or []}),
        "tags": sorted({str(t) for t in data.get("tags") or []}),
        "cpes": sorted({str(c) for c in data.get("cpes") or []}),
    }


def _http_get(url: str) -> str | None:
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise DiscoveryError(f"InternetDB answered HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DiscoveryError(f"InternetDB unreachable: {exc}") from exc
