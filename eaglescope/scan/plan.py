"""What a scan will do, before it starts. No network traffic.

The plan is computed by the same parser the scan uses (`options.parse`), so it
cannot disagree with the run that follows. It answers the questions a person
should ask before scanning someone's estate: how many addresses, how many
requests, which steps touch the targets, and who else sees the names.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from eaglescope.scan import discovery as disc
from eaglescope.scan import email_auth
from eaglescope.scan import options as opts
from eaglescope.scan.options import parse, resolve_profile


def _cidr_addresses(cidrs: list[str]) -> int:
    return sum(ipaddress.ip_network(c, strict=False).num_addresses for c in cidrs)


def build(payload: dict, *, wordlist_path: str = "") -> dict[str, Any]:
    """The plan for a scan request. Raises OptionError when the request is invalid."""
    # The preview is shown before the authorisation box is ticked, so the plan
    # is built as if authorised and the missing tick is reported as a warning.
    authorised = bool(payload.get("authorised"))
    options = parse({**payload, "authorised": True}, wordlist_path=wordlist_path)
    ports = resolve_profile(options.profile)["ports"]
    port_count = len(ports)
    profile_label = resolve_profile(options.profile).get("label", options.profile)

    addresses = len(options.ips) + _cidr_addresses(options.cidrs)
    known_hosts = len(options.domains) + addresses
    # Discovered subdomains are unknown until passive sources answer, so the
    # request count below is a floor for domain-only scans with discovery on.
    discovery = options.subfinder and bool(options.domains)
    probes = known_hosts * port_count

    steps: list[dict[str, Any]] = []
    if discovery:
        steps.append({
            "name": "Find subdomains", "touches_targets": False,
            "third_party": "Public certificate and DNS sources receive each domain name, "
                           "and so do any keyed sources in your subfinder provider file.",
            "detail": f"Passive search for {len(options.domains)} domain(s). "
                      "Finds names you did not list, so the host count can grow.",
        })
    if options.brute_force:
        steps.append({
            "name": "Brute force names (manual)", "touches_targets": True,
            "third_party": "The domain's own name servers receive each guessed name.",
            "detail": f"Guesses each word of your wordlist under each of "
                      f"{len(options.domains)} domain(s), at {options.brute_rate} "
                      "queries a second. Wildcard zones are filtered out. Only the "
                      "domains you typed are guessed, never addresses or found names.",
        })
    if options.wayback and options.domains:
        steps.append({
            "name": "Wayback Machine (old URLs)", "touches_targets": False,
            "third_party": "The Internet Archive (web.archive.org) receives each of your domains.",
            "detail": f"Reads the URLs the archive stored under {len(options.domains)} domain(s). "
                      "Only names that still resolve are probed. Targets get no request.",
        })
    if options.saas_dns and options.domains:
        steps.append({
            "name": "Cloud services from DNS records", "touches_targets": False,
            "third_party": None,
            "detail": f"Reads the TXT and MX records of {len(options.domains)} domain(s) to see "
                      "which cloud services they name. DNS lookups only.",
        })
    if options.email_auth and options.domains:
        steps.append({
            "name": "Email authentication (SPF, DKIM, DMARC)", "touches_targets": False,
            "third_party": "The name servers of your domains receive the lookups.",
            "detail": f"Reads the SPF, DMARC and common DKIM records of {len(options.domains)} domain(s). "
                      f"DKIM is looked up under {len(email_auth.DKIM_SELECTORS)} common selectors, so a "
                      "private selector is not seen. Nothing connects to a web or mail server.",
        })
    if options.permutations and options.domains:
        steps.append({
            "name": "Name permutations (manual)", "touches_targets": True,
            "third_party": "The domain's own name servers receive each guessed name.",
            "detail": f"Tries up to {disc.PERMUTATION_LIMIT} names per domain, built from "
                      f"known names (dev-api, api-old). {len(options.domains)} domain(s) at "
                      f"{disc.PERMUTATION_RATE} queries a second. Wildcard zones are filtered out.",
        })
    if options.neighbour_ptr and addresses:
        steps.append({
            "name": "Reverse DNS on neighbouring addresses", "touches_targets": False,
            "third_party": None,
            "detail": "DNS lookups only. Nothing is sent to the neighbouring addresses.",
        })
    steps.append({
        "name": "DNS lookups", "touches_targets": False,
        "third_party": "The DNS resolvers you use see each name looked up.",
        "detail": "Resolves each name and reverse-resolves each address. Runs in every scan.",
    })
    steps.append({
        "name": "Probe each host", "touches_targets": True, "third_party": None,
        "detail": f"One web request per host on each of {port_count} port(s) "
                  f"({profile_label}). Rate limit {options.rate_limit} requests a second, "
                  f"{options.threads} at once, {options.timeout}s timeout, "
                  f"{options.retries} retries.",
    })
    steps.append({
        "name": "Certificate check", "touches_targets": True, "third_party": None,
        "detail": f"One TLS handshake per host on each of {port_count} port(s), to read the "
                  "certificate's names. Runs in every scan.",
    })
    if options.shodan_internetdb:
        steps.append({
            "name": "Shodan InternetDB lookup", "touches_targets": False,
            "third_party": "Your addresses are sent to Shodan (internetdb.shodan.io).",
            "detail": "Looks up what Shodan has already recorded. Targets get no request.",
        })
    if options.deep_fingerprint:
        steps.append({
            "name": "Deep fingerprint", "touches_targets": True, "third_party": None,
            "detail": "A few GET requests per live endpoint for published version files.",
        })
    if options.screenshots:
        steps.append({
            "name": "Screenshots", "touches_targets": True,
            "third_party": "Scripts on the pages load from their own servers.",
            "detail": "A headless browser visits each live endpoint once and runs its JavaScript.",
        })

    warnings: list[str] = []
    if not authorised:
        warnings.append("Tick the authorisation box before starting. The scan cannot run without it.")
    if known_hosts > opts.CONFIRM_ABOVE:
        warnings.append(
            f"More than {opts.CONFIRM_ABOVE} hosts: the scan pauses after discovery and asks "
            "you to approve the probing step.")
    if options.cidrs and addresses > 4096:
        warnings.append(
            f"Address ranges cover {addresses:,} addresses. Most of them will not answer, "
            "but each one is still probed.")
    if options.deep_fingerprint or options.screenshots:
        warnings.append("This plan includes active checks. Use them only against targets you are allowed to test.")

    # Every scan probes the hosts, so "standard" is the floor. The level says what
    # is added on top: extra requests to the targets, or only third-party lookups.
    if options.deep_fingerprint or options.screenshots:
        level = "deep"
    elif options.shodan_internetdb:
        level = "thorough"
    else:
        level = "standard"
    third_parties = [s["third_party"] for s in steps if s.get("third_party")]

    return {
        "targets": {
            "domains": len(options.domains),
            "addresses": addresses,
            "ranges": len(options.cidrs),
            "known_hosts": known_hosts,
        },
        "ports": {"count": port_count, "profile": profile_label},
        "requests": {
            "probes": probes,
            "discovery_may_add_hosts": discovery,
            "rate_limit_per_second": options.rate_limit,
            "estimated_minutes_at_rate": round(probes / options.rate_limit / 60, 1)
            if options.rate_limit else None,
        },
        "steps": steps,
        "third_parties": third_parties,
        "level": level,
        "needs_approval": known_hosts > opts.CONFIRM_ABOVE,
        "authorised": authorised,
        "warnings": warnings,
    }
