"""Scan options, and turning them into an argument list.

SECURITY: this module exists so that nothing a user types in a browser is ever
concatenated into a command line. Options arrive as a small, typed, validated set
and are turned into an `argv` LIST — never a shell string, and the subprocess is
always started without a shell.

The alternative — "let the user type httpx flags" — would be command injection
with extra steps: `-o /etc/passwd`, `-H $(...)`, or simply `; rm -rf ~`. So the UI
exposes choices, and the choices map to flags here.

Every httpx behaviour flag in `HTTPX_FLAGS` runs unconditionally, same as every
port in the chosen `PORT_PROFILES` entry — nothing here is user-selectable, so
there is no "adding a flag" ceremony left: it's either in one of those two
tuples/dicts or it never reaches argv at all.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from eaglescope.scan.bruteforce import DEFAULT_RATE, WordlistError, rate_ok

# A domain, as strictly as is reasonable. Deliberately narrow: no schemes, no
# paths, no spaces, no shell metacharacters can survive this.
DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)

# A coarse pre-check, not a validator: only decides whether an `ipaddress`
# parse attempt is worth making at all. `ipaddress.ip_network` is the actual
# validator; this just stops "example.com/a/b" (also containing a "/") from
# being sent through that path and misread as a malformed CIDR.
_CIDR_SHAPE = re.compile(r"^[0-9a-f:.]+/\d{1,3}$")

# A real domain portfolio is large. A company of any size holds live brands,
# country domains, defensive registrations, acquisitions, and parked names — the
# list runs to hundreds, and asking somebody to split it across projects would
# fragment the very history this tool exists to build.
#
# So this is a sanity ceiling against a pasted-in file, not a policy. The limit
# that matters is on HOSTS, below: domain count costs enumeration time, but host
# count is what decides how much traffic is sent, and that is the one worth
# gating.
MAX_DOMAINS = 2_000

# The hard ceiling on what one scan will probe. Passive enumeration of a single
# well-known domain returned 23,350 hosts in testing — probing all of them is a
# lot of traffic aimed at strangers, and almost never what somebody meant to do.
# Raised alongside MAX_DOMAINS: a few hundred domains legitimately resolve to far
# more hosts than a single one does.
MAX_HOSTS = 200_000

# Above this, the scan STOPS and asks. Enumeration is passive and harmless;
# probing is not, and consent should be proportional to scale. A number typed
# before you know the size of the estate is not informed consent.
#
# This, not the domain count, is the real safety valve — and it matters more as
# the domain list grows.
CONFIRM_ABOVE = 500

# Domains enumerated at once. subfinder takes roughly half a minute per domain
# against passive sources, so a few hundred done one after another is hours of
# apparent hang. These are read-only queries to third-party APIs, so a modest pool
# is polite and turns that into minutes.
ENUMERATION_WORKERS = 8

# v2: a scan may target a domain, a bare IP address, or a CIDR range, instead
# of only a domain. No `asn` kind — asnmap/dnsx-asn/mapcidr's ASN input all
# require a ProjectDiscovery API key, which this release does not depend on.
TARGET_KINDS = ("domain", "ip", "cidr", "mixed")

# Same reasoning as MAX_DOMAINS: a ceiling against a pasted-in file, not a
# policy against a real list of addresses somebody means to scan.
MAX_IPS = 5_000

# A single CIDR entry is refused outright above this many addresses, with a
# real explanation, rather than silently taking a long time or being caught
# only after mapcidr has already expanded it. 65,536 is a /16 (or a v6 block
# of the same size) — noticeably more than that is very rarely what someone
# pasting in a range meant to do.
MAX_CIDR_ADDRESSES = 65_536


# Port sets, named rather than free-typed. A free-form port string is both a
# validation problem and a way to accidentally launch a 65535-port scan.
# TCP ports that identify devices and remote-access services. Kept in step with the device rules in
# config/devices.yaml; tests/test_open_ports.py checks that every TCP port named there is probed here.
DEVICE_TCP_PORTS = [21, 22, 23, 445, 1433, 1723, 2375, 3306, 3389, 5432, 5900, 6379, 8291,
                    9100, 27017]

PORT_PROFILES: dict[str, dict] = {
    "web": {
        "label": "Standard web (80, 443)",
        "ports": [80, 443],
        "note": "Fastest. Misses anything on an alternate port.",
    },
    "common": {
        "label": "Common web and proxy ports",
        "ports": [80, 443, 8080, 8443, 8000, 8888, 81, 591, 2082, 2087, 3000],
        "note": "A reasonable default for a recurring scan.",
    },
    "wide": {
        "label": "Wide — includes app servers and management ports",
        "ports": [80, 443, 81, 82, 83, 84, 85, 88, 90, 443, 2052, 2053, 2082,
                  2083, 2086, 2087, 2095, 2096, 3000, 3128, 4443, 4433, 5000,
                  7001, 7002, 8000, 8001, 8008, 8080, 8081, 8443, 8834, 8880,
                  8888, 9000, 9090, 9200, 9443, 10000],
        "note": "Finds app servers and consoles. Slower, and more likely to be "
                "noticed.",
    },
    "devices": {
        "label": "Devices — wide, plus remote access, VPN, database and file ports",
        "ports": [80, 443, 81, 82, 83, 84, 85, 88, 90, 2052, 2053, 2082,
                  2083, 2086, 2087, 2095, 2096, 3000, 3128, 4443, 4433, 5000,
                  7001, 7002, 8000, 8001, 8008, 8080, 8081, 8443, 8834, 8880,
                  8888, 9000, 9090, 9200, 9443, 10000] + DEVICE_TCP_PORTS,
        "note": "Also checks SSH, Telnet, FTP, SMB, RDP, VNC, database, IPsec-over-TCP "
                "and appliance management ports (PPTP, Winbox, print). Those answers are "
                "what identify network devices. TCP only: UDP services such as SNMP and "
                "IPsec are not probed by this profile. Slower and more visible than wide.",
    },
}

DEFAULT_PROFILE = "common"

# A custom port list. The UI sends `profile: "custom"` with the typed list in
# `custom_ports`; `parse()` turns that into a canonical `custom:<ports>` string,
# which is what gets stored on a schedule and shown in the run history. Storing
# the expanded list (not the raw text) means a saved schedule keeps scanning
# exactly the ports it was saved with.
CUSTOM_PROFILE = "custom"
CUSTOM_PREFIX = "custom:"
# Every port is one more naabu probe and one more httpx request per open host.
# 500 covers a thorough hand-picked list (every common admin and app-server
# port) without letting a pasted range turn into a 65,535-port scan.
MAX_CUSTOM_PORTS = 500
_PORT_TOKEN = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")


def parse_port_list(text: str) -> list[int]:
    """Expand "80, 443 8000-8010" into a sorted list of unique ports.

    Accepts commas, spaces, semicolons, and newlines as separators, and
    single ports or inclusive ranges. Rejects anything else outright — a port
    list is never handed to a shell or to a flag, it is only ever turned into
    an integer set here."""
    ports: set[int] = set()
    for token in re.split(r"[\s,;]+", str(text or "").strip()):
        if not token:
            continue
        match = _PORT_TOKEN.match(token)
        if not match:
            raise OptionError(
                f"{token!r} is not a port or a range. Use numbers such as "
                f"443, or ranges such as 8000-8100.")
        low = int(match.group(1))
        high = int(match.group(2) or match.group(1))
        if not (1 <= low <= high <= 65535):
            raise OptionError(
                f"{token!r} is outside 1-65535, or its range runs backwards.")
        ports.update(range(low, high + 1))
        if len(ports) > MAX_CUSTOM_PORTS:
            raise OptionError(
                f"A custom list may hold at most {MAX_CUSTOM_PORTS} ports. "
                f"Split a very large range into smaller lists.")
    if not ports:
        raise OptionError("Enter at least one port, such as 80, 443 or 8000-8100.")
    return sorted(ports)


def custom_profile_name(ports: list[int]) -> str:
    return CUSTOM_PREFIX + ",".join(str(p) for p in ports)


def resolve_profile(profile: str) -> dict:
    """The label, note and port list for a stored profile name.

    Works for the named profiles and for a canonical `custom:<ports>` string, so
    a schedule saved with a custom list runs and reports exactly like a named
    one."""
    if profile in PORT_PROFILES:
        return PORT_PROFILES[profile]
    if profile.startswith(CUSTOM_PREFIX):
        ports = parse_port_list(profile[len(CUSTOM_PREFIX):].replace(",", " "))
        return {
            "label": f"Custom list ({len(ports)} ports)",
            "note": "A port list typed in by hand for this scan.",
            "ports": ports,
        }
    raise OptionError(f"unknown port profile {profile!r}")


# httpx behaviour flags. Always on, every scan — no opt-in toggle, same
# reasoning as DNS/network/TLS correlation above: there's no real cost
# tradeoff here worth exposing as a checkbox (unlike naabu/tlsx's genuine
# per-host network cost). `-jarm` and `-asn` used to default off; both are
# unconditional now too. `-asn` needs a local offline database on first use,
# so the very first scan on a fresh install may have a one-time delay while
# that downloads — expected, not a bug.
#
# `-screenshot` is still deliberately absent. It needs a headless browser
# that the image does not ship, and httpx exits 1 when it cannot find one —
# losing the whole scan, enumeration included, for output the analysis
# doesn't consume yet. An option that reliably breaks the run is worse than
# no option.
HTTPX_FLAGS: tuple[str, ...] = (
    "-tech-detect", "-tls-grab", "-favicon", "-body-preview",
    "-follow-redirects", "-jarm", "-asn",
)


# DNS/network analysis (dnsx resolve+reverse, mapcidr aggregate) and TLS
# certificate reading (tlsx) are both core now — every scan gets all of it,
# regardless of target kind, with no opt-in toggle. No `asn_lookup` — asnmap/
# dnsx-asn/mapcidr's ASN input all require a ProjectDiscovery API key, which
# this release does not depend on (see config/cloud_ranges.yaml for the
# credential-free replacement).

# Discovered cert-SAN names are recorded, never auto-probed (probing a name
# nobody entered would defeat the authorisation checkbox this whole module is
# built around) — but recording is still bounded, so a CT-log-scale
# certificate cannot make one run's sidecar unbounded.
MAX_SAN_DISCOVERED = 2_000


class OptionError(ValueError):
    """A scan request that will not be run."""


def classify_target(entry: str) -> tuple[str, str]:
    """Classify one pasted line as ("domain"|"ip"|"cidr", canonical value).

    The canonical value is always produced BY `ipaddress`/the domain regex,
    never passed through from the raw string — the same "nothing typed in a
    browser reaches argv unvalidated" posture `httpx_argv`/`subfinder_argv`
    already rely on. Raises OptionError with a real explanation for anything
    that is none of the three.
    """
    name = str(entry).strip().lower().rstrip(".")
    # Strip a URL scheme, but NOT a path yet — a CIDR's "/28" reads exactly
    # like a URL path segment, so path-stripping has to happen AFTER the CIDR
    # check below, not before it (an earlier version stripped it first and
    # silently turned every CIDR into its own bare network address).
    scheme_stripped = re.sub(r"^[a-z]+://", "", name)

    # Only worth an ip_network() attempt if this is shaped like one — hex
    # digits/dots/colons then a prefix length. Without this guard,
    # "example.com/a/b" also contains a "/" and would otherwise be sent
    # through the CIDR path instead of being read as a URL with a path.
    if _CIDR_SHAPE.match(scheme_stripped):
        try:
            network = ipaddress.ip_network(scheme_stripped, strict=False)
        except ValueError:
            raise OptionError(
                f"{entry!r} looks like an address range but is not a valid "
                f"CIDR block (e.g. 203.0.113.0/24).") from None
        if network.num_addresses > MAX_CIDR_ADDRESSES:
            raise OptionError(
                f"{entry!r} is {network.num_addresses:,} addresses, more than "
                f"the {MAX_CIDR_ADDRESSES:,} ceiling for one range. Probing a "
                f"block that size is a lot of traffic aimed at addresses that "
                f"may not even be yours — split it into smaller ranges if you "
                f"mean all of it.")
        return "cidr", network.compressed

    # Try the whole string as an IP first — splitting on ":" before this would
    # mangle an IPv6 address, which uses ":" as its own separator.
    try:
        address = ipaddress.ip_address(scheme_stripped)
    except ValueError:
        # Might be "203.0.113.5:8080" from a pasted URL. Only worth retrying
        # for the IPv4-with-port shape; a truncated IPv6 address fails
        # ip_address just as validly, so no special-casing is needed there.
        try:
            address = ipaddress.ip_address(
                scheme_stripped.split("/")[0].split(":")[0])
        except ValueError:
            address = None
    if address is not None:
        return "ip", address.compressed

    # Domain: accept a pasted URL by taking its host, but nothing else.
    stripped = scheme_stripped.split("/")[0].split(":")[0]
    if not DOMAIN.match(stripped):
        raise OptionError(
            f"{entry!r} is not a domain, an IP address, or a CIDR range. "
            f"Enter something like example.com, 203.0.113.5, or "
            f"203.0.113.0/24 — not a URL or a wildcard.")
    return "domain", stripped


@dataclass
class ScanOptions:
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    cidrs: list[str] = field(default_factory=list)
    # Derived from what's present: domain | ip | cidr | mixed. Kept as an
    # explicit field (not recomputed ad hoc) because it's recorded on the run
    # (runs.target_kind) so "why does this run look like this" always has an
    # answer.
    target_kind: str = "domain"
    profile: str = DEFAULT_PROFILE
    # Deliberately more conservative than httpx/naabu's own upstream
    # defaults (150/50/10/1) — a wide scan (hundreds of domains, thousands of
    # hosts) pushed at that rate through a NAT'd/rate-limited network path
    # (e.g. Docker Desktop on WSL2) drops connections under load, which reads
    # as a host being dead rather than the request never really landing.
    # Slower and more patient produces a smaller, truer live-host count
    # consistently, instead of a bigger one that changes every run.
    rate_limit: int = 60
    threads: int = 24
    timeout: int = 20
    retries: int = 2
    subfinder: bool = True
    # Passive neighbour sweep: reverse DNS on the other addresses in each known
    # /24. DNS only. Neighbours are never probed; only in-scope names are.
    neighbour_ptr: bool = True
    # Shodan InternetDB lookup on the scan's own addresses. Opt-in, because it
    # sends those addresses to a third party.
    shodan_internetdb: bool = False
    # ACTIVE, opt-in. A few GETs per live endpoint for published version files
    # (config/deep_probes.yaml). The target receives each request.
    deep_fingerprint: bool = False
    # ACTIVE, opt-in. A headless-browser visit to each endpoint for a
    # screenshot of its start page. Needs a Chromium install.
    screenshots: bool = False
    # Passive discovery of names the operator did not list. Each one is opt-in.
    # wayback: the Internet Archive receives the typed domains (a third party);
    # the target gets no request. Only names that still resolve are probed.
    wayback: bool = False
    # DNS TXT and MX records of the typed domains, read for cloud services.
    saas_dns: bool = False
    email_auth: bool = False
    # ACTIVE, opt-in. Names built from known ones (dev-api, api-old), tried as
    # DNS queries under each typed domain, rate-limited. Like brute force.
    permutations: bool = False
    # MANUAL, ACTIVE, opt-in: DNS guesses from the operator's wordlist, against
    # the scan's own domains only (scan/bruteforce.py). Never in a preset or a
    # schedule. `brute_wordlist` is a server path the caller resolved, never one
    # the browser typed.
    brute_force: bool = False
    brute_wordlist: str = ""
    brute_rate: int = DEFAULT_RATE
    # Set once the user has seen the host count and accepted it. Absent, a scan
    # that expands past CONFIRM_ABOVE pauses instead of probing.
    approved_hosts: int = 0
    # A recorded acknowledgement, not a checkbox for show: scanning is an action
    # against someone's infrastructure.
    authorised: bool = False

    def as_dict(self) -> dict:
        return {
            "domains": self.domains, "ips": self.ips, "cidrs": self.cidrs,
            "target_kind": self.target_kind, "profile": self.profile,
            "rate_limit": self.rate_limit,
            "threads": self.threads, "timeout": self.timeout,
            "retries": self.retries, "subfinder": self.subfinder,
            "neighbour_ptr": self.neighbour_ptr,
            "shodan_internetdb": self.shodan_internetdb,
            "deep_fingerprint": self.deep_fingerprint,
            "screenshots": self.screenshots,
            "wayback": self.wayback,
            "saas_dns": self.saas_dns,
            "email_auth": self.email_auth,
            "permutations": self.permutations,
            "brute_force": self.brute_force,
            "brute_rate": self.brute_rate,
            "authorised": self.authorised,
            "approved_hosts": self.approved_hosts,
        }


def parse(payload: dict, *, wordlist_path: str = "") -> ScanOptions:
    """Validate a request from the browser. Raises `OptionError` on anything odd.

    Every numeric bound below is a real limit, not decoration: an unbounded rate
    limit against someone else's estate is a denial-of-service, and an unbounded
    domain list is a way to start a scan nobody can stop.
    """
    raw_targets = payload.get("targets", payload.get("domains")) or []
    if isinstance(raw_targets, str):
        raw_targets = re.split(r"[\s,]+", raw_targets)

    domains: list[str] = []
    ips: list[str] = []
    cidrs: list[str] = []
    for entry in raw_targets:
        raw = str(entry).strip()
        if not raw:
            continue
        kind, value = classify_target(raw)
        if kind == "domain" and value not in domains:
            domains.append(value)
        elif kind == "ip" and value not in ips:
            ips.append(value)
        elif kind == "cidr" and value not in cidrs:
            cidrs.append(value)

    if not (domains or ips or cidrs):
        raise OptionError(
            "Enter at least one domain, IP address, or address range to scan.")
    if len(domains) > MAX_DOMAINS:
        raise OptionError(
            f"{len(domains)} domains exceeds the {MAX_DOMAINS} ceiling. That "
            f"ceiling exists to catch a pasted-in file rather than to limit a real "
            f"portfolio — raise MAX_DOMAINS in eaglescope/scan/options.py if you "
            f"genuinely have more.")
    if len(ips) > MAX_IPS:
        raise OptionError(
            f"{len(ips)} addresses exceeds the {MAX_IPS} ceiling for a pasted "
            f"list — use a CIDR range instead if you mean a whole block.")

    brute = bool(payload.get("brute_force", False))
    brute_rate = DEFAULT_RATE
    if brute:
        if not domains:
            raise OptionError(
                "Brute force guesses names under your domains, so it needs at least one domain.")
        if not wordlist_path:
            raise OptionError("Brute force needs a wordlist: upload one, or choose a stored one.")
        try:
            brute_rate = rate_ok(int(payload.get("brute_rate", DEFAULT_RATE)))
        except (TypeError, ValueError):
            raise OptionError("brute_rate must be a whole number") from None
        except WordlistError as exc:
            raise OptionError(str(exc)) from None

    kinds_present = [k for k, present in
                     (("domain", domains), ("ip", ips), ("cidr", cidrs)) if present]
    target_kind = kinds_present[0] if len(kinds_present) == 1 else "mixed"

    profile = str(payload.get("profile") or DEFAULT_PROFILE)
    if profile == CUSTOM_PROFILE:
        profile = custom_profile_name(
            parse_port_list(str(payload.get("custom_ports") or "")))
    else:
        resolve_profile(profile)  # raises OptionError for an unknown name

    def bounded(key: str, default: int, low: int, high: int) -> int:
        try:
            value = int(payload.get(key, default))
        except (TypeError, ValueError):
            raise OptionError(f"{key} must be a whole number") from None
        if not low <= value <= high:
            raise OptionError(f"{key} must be between {low} and {high}")
        return value

    options = ScanOptions(
        domains=domains,
        ips=ips,
        cidrs=cidrs,
        target_kind=target_kind,
        profile=profile,
        rate_limit=bounded("rate_limit", 60, 1, 1000),
        threads=bounded("threads", 24, 1, 300),
        timeout=bounded("timeout", 20, 1, 60),
        retries=bounded("retries", 2, 0, 3),
        subfinder=bool(payload.get("subfinder", True)),
        neighbour_ptr=bool(payload.get("neighbour_ptr", True)),
        shodan_internetdb=bool(payload.get("shodan_internetdb", False)),
        deep_fingerprint=bool(payload.get("deep_fingerprint", False)),
        screenshots=bool(payload.get("screenshots", False)),
        wayback=bool(payload.get("wayback", False)),
        saas_dns=bool(payload.get("saas_dns", False)),
        email_auth=bool(payload.get("email_auth", False)),
        permutations=bool(payload.get("permutations", False)),
        brute_force=brute,
        brute_wordlist=wordlist_path if brute else "",
        brute_rate=brute_rate,
        authorised=bool(payload.get("authorised")),
        # Defaults to the ceiling, not 0: scans proceed without an interactive
        # "confirm before probing" pause. `len(hosts)` can never exceed
        # MAX_HOSTS (runner.py's hard ceiling raises ScanError first), so this
        # makes NeedsApproval's `approved_hosts < len(hosts)` permanently
        # false for any caller that doesn't explicitly pass a smaller value —
        # nothing in the UI does. The scheduler is unaffected: it already
        # sets `approved_hosts` explicitly before calling parse().
        approved_hosts=bounded("approved_hosts", MAX_HOSTS, 0, MAX_HOSTS),
    )

    if not options.authorised:
        raise OptionError(
            "Confirm you are authorised to scan these targets. This sends real "
            "traffic to real infrastructure.")
    return options


def subfinder_argv(binary: str, domain: str, provider_config: str | None = None) -> list[str]:
    """Passive enumeration only.

    `-oJ -cs` gives one JSON object per name with the sources that returned it,
    so each host can say where it came from (the caller parses that). `-silent`
    keeps the output to those lines. Passive sources only: this does not brute
    force. Brute force is a separate, manual step (scan/bruteforce.py).
    """
    argv = [binary, "-silent", "-all", "-oJ", "-cs", "-d", domain]
    if provider_config:
        # Keyed sources (API keys) live in subfinder's own provider file. EagleScope
        # never reads or stores those keys; it only points subfinder at the file.
        argv += ["-pc", provider_config]
    return argv


def httpx_argv(binary: str, options: ScanOptions, *, input_path: str,
               output_path: str, ports_prescoped: bool = False,
               store_dir: str | None = None, browser: bool = False) -> list[str]:
    """Build the httpx command as a list. Never a string, never via a shell.

    `ports_prescoped=True` means `input_path` already has one `host:port` per
    line (naabu found that port open) — omit `-ports` entirely. Confirmed
    against the real httpx binary: `-ports` does not merge with an embedded
    port, it OVERRIDES it — passing both silently throws away naabu's work
    and probes the whole profile again on top.
    """
    argv = [
        binary,
        "-list", input_path,
        "-csv",
        "-output", output_path,
    ]
    if not ports_prescoped:
        ports = resolve_profile(options.profile)["ports"]
        argv += ["-ports", ",".join(str(p) for p in sorted(set(ports)))]
    argv += [
        "-status-code", "-content-length", "-title", "-web-server",
        "-cdn", "-cname", "-ip", "-location",
        "-rate-limit", str(options.rate_limit),
        "-threads", str(options.threads),
        "-timeout", str(options.timeout),
        "-retries", str(options.retries),
        "-no-color",
        "-silent",
    ]
    # Passive evidence: keep each endpoint's raw response so headers, cookies
    # and page markup can be read after the probe. Costs no extra requests.
    if store_dir:
        argv += ["-sr", "-srd", store_dir]
        # Opt-in and only when a browser exists. The start page only, not
        # a full-length page, which keeps each image small.
        if options.screenshots and browser:
            argv += ["-ss", "-system-chrome", "-st", "20", "-no-screenshot-full-page"]
    argv.extend(HTTPX_FLAGS)
    return argv


def naabu_argv(binary: str, options: ScanOptions, *, input_path: str) -> list[str]:
    """Scan `input_path` (one host/IP per line) for open ports, scoped to the
    same port list `httpx_argv` would otherwise probe blindly. Output is
    JSON lines, one per OPEN port only (confirmed against the real naabu
    binary: `{"host","ip","port","protocol","tls",...}`) — its own `tls`
    field is unreliable (seen `false` on a port confirmed serving HTTPS), so
    callers must not use it; TLS-capability is decided from httpx's own
    results instead (see `runner.py::_run_tlsx`).

    `-s c` (TCP connect, not raw SYN) is not a preference — this container
    runs with `cap_drop: ["ALL"]` (docker-compose.yml), and SYN scanning
    needs a capability that setup deliberately doesn't grant.
    """
    ports = resolve_profile(options.profile)["ports"]
    return [
        binary, "-list", input_path,
        "-port", ",".join(str(p) for p in sorted(set(ports))),
        "-scan-type", "c",
        "-c", str(options.threads),
        "-json", "-silent", "-duc",
    ]


def dnsx_ptr_argv(binary: str, *, input_path: str) -> list[str]:
    """Reverse DNS on a list of IPs, one per line in `input_path`.

    A named endpoint is what the rest of the pipeline keys on
    (`loader._host_from` prefers a name over a bare address), so an IP or CIDR
    scan target resolves through this before anything is handed to httpx.

    `-resp-only` and `-j` combine fine (confirmed against real dnsx v1.2.2
    output — `-resp-only` only affects the plain-text path); kept together
    so the JSONL result always carries the full record.
    """
    return [binary, "-l", input_path, "-ptr", "-resp-only", "-j",
            "-silent", "-nc", "-duc"]


def mapcidr_expand_argv(binary: str, *, input_path: str) -> list[str]:
    """Expand one or more CIDR ranges (one per line in `input_path`) into
    individual addresses.

    mapcidr has NO `-json` output mode at all (confirmed against the real
    v1.1.97 binary) — this is plain one-address-per-line stdout, parsed with
    `.splitlines()`, never a JSON decoder. `-skip-base -skip-broadcast` drops
    the network/broadcast addresses, which nothing ever answers on — though
    confirmed against the real binary, `-skip-broadcast` is a literal
    "ends in .255" check, not a true broadcast-address calculation, so on a
    subnet narrower than a /24 (e.g. this function's own /30 test case) the
    real broadcast address can still come through. Harmless: httpx simply
    gets no response from it, same as any other dead address.
    """
    return [binary, "-cl", input_path, "-silent", "-duc",
            "-skip-base", "-skip-broadcast"]


def dnsx_bruteforce_argv(binary: str, *, domain: str, wordlist: str, rate: int) -> list[str]:
    """DNS guesses: `wordlist` joined to `domain`, one query each, at most `rate`
    per second. Resolved names come back as JSON lines with their A records, so
    the runner can drop wildcard answers itself: dnsx does not filter them in this
    mode (tested against a wildcard zone; -wt and -wd do not remove them). The rate
    is a hard limit, never left to dnsx's default (unlimited)."""
    return [binary, "-d", domain, "-w", wordlist, "-rl", str(int(rate)), "-json", "-silent"]


def dnsx_records_argv(binary: str, *, input_path: str) -> list[str]:
    """TXT and MX records for a list of domains (one per line in `input_path`), as
    JSON lines with `txt` and `mx` arrays. Read only to see which cloud services a
    domain names in its verification and mail records. DNS queries only."""
    return [binary, "-l", input_path, "-txt", "-mx", "-resp", "-j", "-silent", "-nc", "-duc"]


def dnsx_resolve_argv(binary: str, *, input_path: str) -> list[str]:
    """Resolve a list of domains (one per line in `input_path`) to their A/AAAA
    records and CNAME chain — the domain->IP half of the core DNS/network
    analysis pass every scan runs.

    No `-asn`/`-cdn` here: `-asn` hits dnsx's own ASN lookup, which shares the
    same ProjectDiscovery-key dependency as asnmap and mapcidr's ASN input,
    and this release does not depend on that (see config/cloud_ranges.yaml).
    """
    return [binary, "-l", input_path, "-a", "-aaaa", "-cname", "-j",
            "-silent", "-nc", "-duc"]


def mapcidr_aggregate_argv(binary: str, *, input_path: str) -> list[str]:
    """Collapse a list of IPs/CIDRs (one per line in `input_path`) into the
    smallest set of CIDR blocks that covers them — reported in the Network
    view rather than probed, so it costs nothing to compute for every
    correlated scan."""
    return [binary, "-cl", input_path, "-aggregate", "-silent", "-duc"]


def tlsx_argv(binary: str, options: ScanOptions, *, input_path: str) -> list[str]:
    """Pull TLS certificate data for a list of hosts/IPs (one per line in
    `input_path`) — runs on every scan, same as the DNS/network analysis pass.

    Deliberately does NOT pass `-san`/`-cn`/`-so`/`-tv`/`-cipher`: confirmed
    against the real tlsx v1.2.2 binary, `-san`/`-cn` cannot be combined with
    ANY other probe flag ("san or cn flag cannot be used with other probes"),
    and — the reason this costs nothing — `-json` mode already returns every
    one of those fields regardless of which probe flags are passed, including
    zero of them. `-hash` needs `=` syntax (`-hash sha256`, space-separated,
    fails outright) — confirmed the hard way, see
    tests/fixtures/correlation/README.md. `-rps` derives SNI from reverse PTR,
    which is what makes probing a bare IP for a cert worth doing at all.
    """
    return [
        binary, "-l", input_path,
        "-ex", "-ss", "-mm", "-un", "-hash=sha256", "-jarm", "-rps",
        "-j", "-silent", "-nc", "-duc",
        "-timeout", str(options.timeout), "-retry", str(options.retries),
    ]


def manual_commands(profile: str = DEFAULT_PROFILE) -> list[dict]:
    """The commands to run this by hand, generated from the same tables the
    built-in scanner uses.

    Derived rather than written out, so the guide cannot drift from what the tool
    actually runs — a copied command that produces a CSV missing `-body-preview`
    silently disables a set of checks.
    """
    defaults = ScanOptions(domains=["example.com"], profile=profile)
    httpx = httpx_argv("httpx", defaults, input_path="hosts.txt",
                       output_path="scan.csv")
    return [
        {
            "step": "Find the subdomains",
            "command": " ".join(subfinder_argv("subfinder", "example.com"))
                       + " -o hosts.txt",
            "note": "Passive sources only. Repeat for each domain you own, "
                    "appending with -o.",
        },
        {
            "step": "Probe what answers",
            "command": " ".join(httpx),
            "note": "The flags matter: -tls-grab, -favicon and -body-preview each "
                    "unlock checks that are otherwise skipped.",
        },
        {
            "step": "Upload scan.csv",
            "command": "",
            "note": "Drop it below. Or from a terminal: "
                    "eaglescope ingest scan.csv --project <name>",
        },
    ]


def catalogue() -> dict:
    """What the UI offers. Derived from the same tables that build argv, so the
    form cannot drift from what is actually runnable."""
    return {
        "profiles": {
            **{key: {"label": spec["label"], "note": spec["note"],
                     "port_count": len(set(spec["ports"]))}
               for key, spec in PORT_PROFILES.items()},
            # Not a fixed list: the UI shows a text box and sends the typed
            # ports as `custom_ports`. Listed so the picker can offer it.
            CUSTOM_PROFILE: {"label": "Custom port list…",
                             "note": "Type the ports to check, such as 80, 443 "
                                     "or 8000-8100.",
                             "port_count": None, "custom": True},
        },
        "default_profile": DEFAULT_PROFILE,
        "target_kinds": list(TARGET_KINDS),
        # The equivalent commands, for anyone who would rather run it themselves.
        "manual": manual_commands(),
        "limits": {
            "max_custom_ports": MAX_CUSTOM_PORTS,
            "max_domains": MAX_DOMAINS,
            "max_ips": MAX_IPS,
            "max_cidr_addresses": MAX_CIDR_ADDRESSES,
            "max_hosts": MAX_HOSTS,
            "max_san_discovered": MAX_SAN_DISCOVERED,
            "confirm_above": CONFIRM_ABOVE,
            # Roughly how long enumeration takes, so a large list can warn rather
            # than appear to hang.
            "seconds_per_domain": 30,
            "enumeration_workers": ENUMERATION_WORKERS,
            "rate_limit": [1, 1000],
            "threads": [1, 300],
            "timeout": [1, 60],
            "retries": [0, 3],
        },
    }
