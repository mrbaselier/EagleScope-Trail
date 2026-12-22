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

* **Wayback Machine (old URLs).** The Internet Archive's record of URLs under
  each typed domain. It finds hosts and paths that DNS no longer shows. The
  archive receives the domain (a third party); the target gets no request.
* **Cloud services from DNS records.** TXT and MX records name the services a
  domain was set up with (verification tokens, mail providers). DNS only.
* **Name permutations.** Names built from known ones (dev-api, api-old) and
  tried under each typed domain. Active DNS, rate-limited, opt-in.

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
import re
import urllib.error
import urllib.parse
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


def _get(url: str, *, service: str, timeout: int = 10, max_bytes: int | None = None) -> str | None:
    """GET `url`. None for a 404; DiscoveryError for any other failure, or a
    body over `max_bytes`."""
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read() if max_bytes is None else response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise DiscoveryError(f"{service} answered HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DiscoveryError(f"{service} unreachable: {exc}") from exc
    if max_bytes is not None and len(raw) > max_bytes:
        raise DiscoveryError(f"{service} sent more than {max_bytes} bytes")
    return raw.decode("utf-8", errors="replace")


def _http_get(url: str) -> str | None:
    return _get(url, service="InternetDB")


# ── Wayback Machine: old URLs (passive for the target; the archive is a third party) ──

WAYBACK_URL = ("https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
               "&output=json&fl=original&collapse=urlkey&limit={limit}")
WAYBACK_ROW_LIMIT = 20000
WAYBACK_MAX_BYTES = 30_000_000
_DOMAIN_RE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")
_LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def _host_of(url: str) -> str | None:
    try:
        host = urllib.parse.urlsplit(url).hostname
    except ValueError:
        return None
    return normalise_name(host) if host else None


def wayback_names(domain: str, *, fetch: Callable[[str], str | None] | None = None,
                  limit: int = WAYBACK_ROW_LIMIT) -> tuple[set[str], bool]:
    """Hostnames under `domain` that the Wayback Machine has stored a URL for.

    Returns (names, truncated). `truncated` is True when the archive held at
    least `limit` URLs, so some were not read. `fetch` is injectable so tests
    never touch the network. The domain is validated before it goes into a URL.
    """
    name = normalise_name(domain)
    if not _DOMAIN_RE.fullmatch(name):
        raise DiscoveryError(f"not a domain name: {domain!r}")
    url = WAYBACK_URL.format(domain=name, limit=int(limit))
    if fetch is None:
        body = _get(url, service="Wayback Machine", timeout=60, max_bytes=WAYBACK_MAX_BYTES)
    else:
        body = fetch(url)
    if not body or not body.strip():
        return set(), False
    try:
        rows = json.loads(body)
    except ValueError as exc:
        raise DiscoveryError("Wayback Machine returned something that is not JSON") from exc
    if not isinstance(rows, list):
        raise DiscoveryError("Wayback Machine returned an unexpected shape")
    names: set[str] = set()
    for row in rows:
        value = row[0] if isinstance(row, list) and row and isinstance(row[0], str) else ""
        host = _host_of(value)
        if host and in_scope(host, [name]):
            names.add(host)
    # The first row is the column header; the rest are archived URLs.
    truncated = len(rows) - 1 >= limit
    return names, truncated


# ── Cloud services named by DNS records (DNS only) ─────────────────────────

# A record is evidence that a service was set up for the domain. It does not
# prove the service is still in use. Needles are lower case.
SAAS_TXT = (
    ("Microsoft 365", ("ms=", "include:spf.protection.outlook.com")),
    ("Google Workspace", ("google-site-verification=", "include:_spf.google.com")),
    ("Atlassian", ("atlassian-domain-verification=",)),
    ("Slack", ("slack-domain-verification=",)),
    ("Zoom", ("zoom_verify_",)),
    ("Adobe", ("adobe-idp-site-verification=",)),
    ("Apple", ("apple-domain-verification=",)),
    ("Dropbox", ("dropbox-domain-verification=",)),
    ("Facebook", ("facebook-domain-verification=",)),
    ("Notion", ("notion-domain-verification=",)),
    ("Stripe", ("stripe-verification=",)),
    ("Mailchimp", ("include:servers.mcsv.net",)),
    ("SendGrid", ("include:sendgrid.net",)),
    ("Mailgun", ("include:mailgun.org",)),
    ("Amazon SES", ("include:amazonses.com",)),
)
SAAS_MX = (
    ("Microsoft 365", ("mail.protection.outlook.com",)),
    ("Google Workspace", ("aspmx.l.google.com", "googlemail.com")),
    ("Proofpoint", ("pphosted.com",)),
    ("Mimecast", ("mimecast",)),
    ("Barracuda", ("barracudanetworks.com",)),
)


def saas_footprint(txt: Iterable[str], mx: Iterable[str]) -> list[str]:
    """The services a domain's TXT and MX records name, sorted."""
    texts = [str(t).lower() for t in txt]
    hosts = [str(m).lower() for m in mx]
    found = {service for service, needles in SAAS_TXT
             if any(n in t for t in texts for n in needles)}
    found |= {service for service, needles in SAAS_MX
              if any(n in h for h in hosts for n in needles)}
    return sorted(found)


# ── Name permutations (active DNS, opt-in) ─────────────────────────────────

PERMUTATION_RATE = 25
PERMUTATION_LIMIT = 2000
PERMUTATION_AFFIXES = (
    "dev", "test", "stage", "staging", "uat", "qa", "old", "new", "legacy", "backup",
    "bak", "tmp", "demo", "beta", "preview", "internal", "intranet", "admin", "api",
    "app", "portal", "vpn", "mail", "sandbox", "archive", "static",
)


def labels_under(domain: str, names: Iterable[str]) -> set[str]:
    """The label directly under `domain` for each name below it: for a.b.example.com
    under example.com that is 'b'. Names whose label is not valid are skipped."""
    suffix = "." + normalise_name(domain)
    out: set[str] = set()
    for raw in names:
        name = normalise_name(raw)
        if name.endswith(suffix):
            label = name[: -len(suffix)].split(".")[-1]
            if _LABEL_RE.fullmatch(label):
                out.add(label)
    return out


def permutation_words(labels: Iterable[str], limit: int = PERMUTATION_LIMIT) -> list[str]:
    """Labels to try under one domain, most likely first: each affix on its own,
    then every known label with each affix before and after it. Capped at `limit`."""
    ordered: list[str] = []
    seen: set[str] = set()

    def add(word: str) -> None:
        if word not in seen and len(word) <= 63 and _LABEL_RE.fullmatch(word):
            seen.add(word)
            ordered.append(word)

    for affix in PERMUTATION_AFFIXES:
        add(affix)
    for base in sorted(set(labels)):
        for affix in PERMUTATION_AFFIXES:
            add(f"{affix}-{base}")
            add(f"{base}-{affix}")
    return ordered[:limit]
