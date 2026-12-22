"""Email authentication of a typed domain: its SPF, DKIM and DMARC records.

DNS only. For a domain this reads the TXT records of the domain itself, of `_dmarc.<domain>`,
and of `<selector>._domainkey.<domain>` for a short list of common DKIM selectors. The queries
go to the domain's own name servers. Nothing connects to a web or mail server.

Two limits are part of the result, not hidden:
- DKIM is found only when one of the common selectors exists. Its absence proves nothing.
- The check covers the domain you typed. Subdomains usually inherit it, but may override it.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

# Selectors that common mail providers and senders publish their DKIM keys under.
# Not exhaustive: a domain with a private selector shows "not found" here.
DKIM_SELECTORS = (
    "default", "selector1", "selector2", "google", "k1", "k2", "k3", "mandrill", "mte1",
    "s1", "s2", "smtpapi", "dkim", "mail", "zoho", "mailjet", "amazonses",
    "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3",
)

_ALL_RE = re.compile(r"^([+\-~?]?)all$", re.I)
# Terms that make a resolver look something up (RFC 7208 counts these; the limit is 10).
# A qualifier (+ - ~ ?) may come first, so `-a:host` and `~mx` are lookups too.
_LOOKUP_RE = re.compile(r"^[+\-~?]?(include:|exists:|redirect=|a([:/]|$)|mx([:/]|$)|ptr([:/]|$))", re.I)


def query_names(domain: str) -> list[str]:
    """Every DNS name read for one domain: the domain, _dmarc, and each DKIM selector."""
    names = [domain, f"_dmarc.{domain}"]
    names += [f"{selector}._domainkey.{domain}" for selector in DKIM_SELECTORS]
    return names


def _records(texts: Iterable[str], prefix: str) -> list[str]:
    """The TXT records that start with `prefix` (case-insensitive), as one string each."""
    found = []
    for text in texts or []:
        value = str(text).strip().strip('"')
        if value.lower().startswith(prefix):
            found.append(value)
    return found


def parse_spf(txts: Iterable[str]) -> dict[str, Any] | None:
    """The SPF record of a domain, read for its strictness, or None when there is none."""
    records = _records(txts, "v=spf1")
    if not records:
        return None
    problems: list[str] = []
    if len(records) > 1:
        problems.append("more than one SPF record: receivers treat the domain as having no valid SPF")
    record = records[0]
    terms = record.split()[1:]
    qualifier: str | None = None
    for term in terms:
        match = _ALL_RE.match(term)
        if match:
            # A bare `all` means `+all`, which accepts mail from anyone.
            qualifier = match.group(1) or "+"
    lookups = sum(1 for term in terms if _LOOKUP_RE.match(term))
    if lookups > 10:
        problems.append(f"{lookups} DNS lookups: receivers stop after 10 and the record fails")
    return {
        "record": record,
        "all": qualifier,  # "-", "~", "?", "+", or None when the record has no `all` term
        "lookups": lookups,
        "problems": problems,
    }


def parse_dmarc(txts: Iterable[str]) -> dict[str, Any] | None:
    """The DMARC policy of a domain (`_dmarc.<domain>`), or None when there is none."""
    records = _records(txts, "v=dmarc1")
    if not records:
        return None
    problems: list[str] = []
    if len(records) > 1:
        problems.append("more than one DMARC record: receivers ignore DMARC for the domain")
    tags: dict[str, str] = {}
    for part in records[0].split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p", "").lower() or None
    if policy not in (None, "none", "quarantine", "reject"):
        problems.append("no valid policy (p=) tag")
        policy = None
    elif policy is None:
        problems.append("no valid policy (p=) tag")
    try:
        pct = int(tags.get("pct", "100"))
    except ValueError:
        pct = 100
        problems.append("the pct= tag is not a number")
    return {
        "record": records[0],
        "policy": policy,
        "subdomain_policy": tags.get("sp", "").lower() or None,
        "pct": pct,
        "reports": bool(tags.get("rua")),
        "problems": problems,
    }


def _is_dkim_key(text: str) -> bool:
    """A DKIM key record: `v=DKIM1` and a public key `p=`, which is how a key is published."""
    value = str(text).lower()
    return "v=dkim1" in value or ("k=" in value and "p=" in value)


def dkim_found(answers: dict[str, list[str]]) -> dict[str, Any]:
    """Which of the common selectors publish a DKIM key. `answers` maps the query name
    `<selector>._domainkey.<domain>` to its TXT records."""
    selectors = []
    for selector in DKIM_SELECTORS:
        for name, texts in answers.items():
            if name.lower().startswith(f"{selector}._domainkey.") and any(
                    _is_dkim_key(t) for t in texts or []):
                selectors.append(selector)
                break
    return {"selectors": sorted(set(selectors)), "tried": len(DKIM_SELECTORS)}


def assess(spf: dict[str, Any] | None, dmarc: dict[str, Any] | None,
           dkim: dict[str, Any]) -> list[dict[str, str]]:
    """Plain findings about a domain's mail authentication. Each has an id, a severity
    (critical, high, medium, low or info), a title and what to do about it."""
    findings: list[dict[str, str]] = []

    def add(fid: str, severity: str, title: str, fix: str) -> None:
        findings.append({"id": fid, "severity": severity, "title": title, "fix": fix})

    if spf is None:
        add("spf-missing", "medium", "No SPF record",
            "Publish a TXT record that starts with v=spf1 and lists the services that send mail for the domain, ending in -all.")
    else:
        for problem in spf["problems"]:
            add("spf-invalid", "medium", f"SPF record problem: {problem}",
                "Keep one SPF record and stay under 10 DNS lookups (flatten or remove unused includes).")
        if spf["all"] == "+":
            add("spf-open", "high", "SPF accepts mail from any server (+all or a bare all)",
                "Change the final term to -all, or ~all while you test.")
        elif spf["all"] is None or spf["all"] == "?":
            add("spf-neutral", "low", "SPF does not reject unlisted senders",
                "End the record with -all once every sending service is listed.")
        elif spf["all"] == "~":
            add("spf-soft", "info", "SPF soft-fails unlisted senders (~all)",
                "Change the final term to -all once every sending service is listed.")

    if dmarc is None:
        add("dmarc-missing", "medium", "No DMARC record",
            "Publish a TXT record at _dmarc.<domain> with v=DMARC1; p=none; rua=mailto:<address>, then move to quarantine or reject.")
    else:
        for problem in dmarc["problems"]:
            add("dmarc-invalid", "medium", f"DMARC record problem: {problem}",
                "Fix the DMARC record at _dmarc.<domain>.")
        if dmarc["policy"] == "none":
            add("dmarc-monitor", "low", "DMARC only monitors (p=none); spoofed mail is still delivered",
                "Review the reports, then set p=quarantine and later p=reject.")
        elif dmarc["policy"] == "quarantine":
            add("dmarc-quarantine", "info", "DMARC quarantines spoofed mail (p=quarantine)",
                "Move to p=reject when the reports show no legitimate mail failing.")
        if dmarc["policy"] and dmarc["pct"] < 100:
            add("dmarc-partial", "low", f"DMARC applies to only {dmarc['pct']}% of mail",
                "Raise pct to 100 once the reports are clean.")

    if not dkim["selectors"]:
        add("dkim-unseen", "info",
            f"No DKIM key found under the {dkim['tried']} common selectors",
            "Check the selector your mail provider uses. A key under a private selector is not seen here.")
    return findings


def build(domain: str, answers: dict[str, list[str]]) -> dict[str, Any]:
    """The full result for one domain, from the TXT records returned for its query names."""
    domain = domain.strip().rstrip(".").lower()
    spf = parse_spf(answers.get(domain, []))
    dmarc = parse_dmarc(answers.get(f"_dmarc.{domain}", []))
    dkim = dkim_found(answers)
    return {
        "domain": domain,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "findings": assess(spf, dmarc, dkim),
    }
