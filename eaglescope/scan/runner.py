"""Run subfinder, then httpx, then hand the CSV to the normal ingest path.

**This is the only part of EagleScope that generates traffic to someone else's
infrastructure.** Analysis stays offline: the output of this module is a CSV, and
from there everything follows exactly the same path as a file you uploaded. That
matters for trust — a scan and an upload produce identical runs, so nothing about
the analysis depends on how the data arrived.

Design notes:

* Subprocesses are started with an argv list and never a shell. See `options.py`.
* Progress is reported by counting lines, because neither tool emits structured
  progress. Approximate but honest: the phase and the counts are real.
* Cancellation terminates the process group, since httpx spawns workers.
* A scan that finds nothing is a result, not an error, and says so.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from eaglescope.scan import deep, disabled, discovery, email_auth, evidence, retry, tools
from eaglescope.scan import options as opts

# Bounded retry applied to each transient, per-tool subprocess call
# (subfinder per-domain, naabu, dnsx/mapcidr/tlsx) — enough to ride out a
# rate-limited upstream or a dropped connection without turning one blip
# into a permanently-missing result, without letting a genuinely-broken
# tool retry forever.
_RETRY_ATTEMPTS = 3
_RETRY_BASE_DELAY_S = 2.0
_RETRY_MAX_DELAY_S = 30.0

# Long enough for a wide scan of a large estate, short enough that a wedged
# process does not hold a slot forever.
DEFAULT_TIMEOUT = 6 * 60 * 60


class ScanError(RuntimeError):
    pass


class ProcessKilled(ScanError):
    """A scanner subprocess was terminated by a signal it didn't send
    itself — almost always the OS (or Docker) killing it for using too much
    memory, not the tool failing on its own. Distinct from a plain nonzero
    exit: a signal-killed httpx run should never be trusted as "complete
    with fewer rows", however many rows it managed to write before dying —
    see `_probe`, where this is the one failure that is always re-raised
    regardless of partial output."""


class EmptyResult(RuntimeError):
    """The scan ran to completion and genuinely found nothing to probe or
    nothing that answered — a domain with no live subdomains, an address
    range that resolved to nothing, a host list that probed clean. Distinct
    from `ScanError`: nothing here needs fixing on this machine, so the UI
    should say so calmly rather than showing the same red "scan failed" it
    shows for a missing tool or a crashed subprocess."""


class Cancelled(RuntimeError):
    pass


class NeedsApproval(RuntimeError):
    """Enumeration found more hosts than the caller has agreed to probe.

    Raised between the passive and active phases. Enumeration has already happened
    and cost nobody anything; probing is the part that sends traffic, so the
    decision belongs here — once the size is known — rather than in a number typed
    before anyone knew how big the estate was.
    """

    def __init__(self, hosts: list[str]):
        super().__init__(f"{len(hosts)} hosts found — confirm before probing")
        self.hosts = hosts


@dataclass
class Progress:
    phase: str = "starting"
    message: str = ""
    hosts_found: int = 0
    hosts_total: int = 0
    endpoints_found: int = 0
    domains_done: int = 0
    domains_total: int = 0
    started_at: float = field(default_factory=time.time)
    log: list[str] = field(default_factory=list)
    # Structured, never-truncated-out-of-view record of every tool call that
    # exhausted its retries — distinct from `log`, which only ever shows its
    # last 40 lines to the UI and would bury a failure from early in a long
    # scan by the time the run finishes.
    failures: list[dict] = field(default_factory=list)
    # What each external tool is doing right now, for the UI: the command as
    # run (paths shortened, port list summarised), the ports it was asked to
    # check, and — for naabu — how many open ports it has found so far.
    activity: dict = field(default_factory=dict)

    def note(self, line: str, *, keep: int = 200) -> None:
        self.log.append(line)
        # A bounded log: a wide scan emits tens of thousands of lines and the UI
        # only ever shows the tail.
        if len(self.log) > keep:
            del self.log[: len(self.log) - keep]

    def note_failure(self, *, tool: str, target: str, attempts: int,
                     error: str, keep: int = 500) -> None:
        self.failures.append({
            "tool": tool, "target": target, "attempts": attempts, "error": error,
        })
        if len(self.failures) > keep:
            del self.failures[: len(self.failures) - keep]

    def as_dict(self) -> dict:
        return {
            "phase": self.phase,
            "message": self.message,
            "hosts_found": self.hosts_found,
            "hosts_total": self.hosts_total,
            "endpoints_found": self.endpoints_found,
            "domains_done": self.domains_done,
            "domains_total": self.domains_total,
            "elapsed": int(time.time() - self.started_at),
            "log": self.log[-40:],
            "failures": self.failures,
            "activity": self.activity,
        }


def describe_command(argv: list[str]) -> str:
    """A command line fit for a person to read: the binary's name, its flags,
    and the port list summarised rather than printed in full. Only for display —
    what actually runs is always the untouched `argv` list."""
    shown: list[str] = []
    skip_next = False
    for index, arg in enumerate(argv):
        if skip_next:
            skip_next = False
            continue
        if index == 0:
            shown.append(os.path.basename(arg))
        elif arg in ("-port", "-ports") and index + 1 < len(argv):
            count = len(argv[index + 1].split(","))
            shown += [arg, f"<{count} ports>"]
            skip_next = True
        elif os.path.isabs(arg):
            shown.append(os.path.basename(arg))
        else:
            shown.append(arg)
    return " ".join(shown)


# Hard ceiling on endpoints the deep probes visit. Each one is several requests.
MAX_DEEP_ENDPOINTS = 500


def _endpoint_key(url: str) -> tuple[str, int]:
    """(host, port) of a probed URL, the same key ingest uses for an endpoint."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        port = 0
    return host, port


def _ports_label(ports: dict[str, int]) -> str:
    if not ports:
        return "none yet"
    ordered = sorted(ports.items(), key=lambda kv: int(kv[0]))
    return ", ".join(f"{port} ({count})" for port, count in ordered)



# Where a name came from, as the Found by column shows it.
YOU_ENTERED = "you entered"
NEIGHBOUR_PTR = "neighbour reverse DNS"
SHODAN = "Shodan InternetDB"
BRUTE_FORCE = "wordlist brute force"
WAYBACK = "Wayback Machine"
PERMUTATION = "name permutation"


def _parse_subfinder_line(line: str) -> tuple[str, set[str]]:
    """One line of subfinder output: a JSON object with `-oJ` (the name, and the
    sources that returned it), or a bare name from a binary without JSON."""
    text = line.strip()
    if not text:
        return "", set()
    if not text.startswith("{"):
        return text.lower(), set()
    try:
        rec = json.loads(text)
    except json.JSONDecodeError:
        return "", set()
    host = str(rec.get("host") or "").strip().lower()
    sources = rec.get("sources")
    if not isinstance(sources, list):
        sources = [rec.get("source")]
    return host, {str(s).strip().lower() for s in sources if s}


def _open_port_records(pairs: list[str]) -> list[dict]:
    """naabu's "host:port" strings as records. The port is after the last colon, so an IPv6 host works."""
    out: list[dict] = []
    for pair in pairs:
        host, _, port = pair.rpartition(":")
        if host and port.isdigit():
            out.append({"host": host, "port": int(port)})
    return out


class ScanRun:
    """One scan. Owns its subprocesses so it can be cancelled."""

    def __init__(self, options: opts.ScanOptions, *, workdir: Path | None = None,
                 on_progress: Callable[[Progress], None] | None = None,
                 disabled: frozenset[str] = frozenset()):
        self.options = options
        # Names the project has disabled. Nothing is probed under them.
        self.disabled = disabled
        self.progress = Progress(domains_total=len(options.domains))
        self.on_progress = on_progress
        # Sidecar files produced alongside the httpx CSV — currently just the
        # opt-in correlation JSON, if that step ran. A scan and an upload
        # still produce identical runs: an upload simply has no sidecar, and
        # every v2 field degrades to empty rather than breaking.
        self.artifacts: dict[str, Path] = {}
        # ip -> ptr hostname, populated by `_resolve_ip_cidr_targets` for
        # every IP/CIDR target that has a reverse record. DNS/network
        # correlation reuses this instead of asking dnsx the same question
        # twice.
        self._ptr_cache: dict[str, str] = {}
        # Passive discovery (scan/discovery.py). Filled before probing and
        # written into the correlation sidecar, so it is shown with the run.
        self._addresses: list[str] = []
        self._neighbours: list[dict] = []
        self._shodan: dict[str, dict] = {}
        # Cloud services each typed domain's TXT and MX records name, keyed by domain.
        self._saas: dict[str, list[str]] = {}
        # domain -> SPF, DKIM and DMARC result (scan/email_auth.py)
        self._email: dict[str, dict] = {}
        # Evidence from what the endpoints returned (scan/evidence.py), and the
        # opt-in active checks (scan/deep.py). Each is written into the sidecar.
        self._components: list[dict] = []
        self._screenshots: dict[str, str] = {}
        # Where each name came from: a subfinder source, "you entered", the
        # neighbour sweep or Shodan. Keyed by name, written to the sidecar.
        self._found_by: dict[str, set[str]] = {}
        # Deep scans only: the page title and components read from the page
        # after its JavaScript ran (httpx's headless body, no extra request).
        self._rendered_titles: dict[str, str] = {}
        self._evidence_status: dict = {"ran": False, "skip_reason": "",
                                       "inputs": 0, "outputs": 0}
        self._deep_status: dict = {"ran": False, "skip_reason": "turned off for this scan",
                                   "inputs": 0, "outputs": 0}
        self._discovery: dict[str, dict] = {
            name: {"ran": False, "skip_reason": "turned off for this scan",
                   "inputs": 0, "outputs": 0}
            for name in ("neighbour_ptr", "shodan_internetdb", "wayback", "saas_dns", "email_auth",
                         "permutations")
        }
        self._cancelled = threading.Event()
        # A SET, not a single slot: enumeration runs several subfinder processes at
        # once, and a single-process field would leave every worker but the last
        # one running after a cancel.
        self._processes: set[subprocess.Popen] = set()
        self._lock = threading.Lock()
        self._workdir = workdir
        self._owns_workdir = workdir is None
        self._probe_done = threading.Event()
        # Set by run() once port-scanning has happened — None until then
        # (e.g. if the scan fails before reaching that stage). False means
        # naabu didn't scope this run's ports (absent, or failed after every
        # retry) and it fell back to probing the whole profile — recorded so
        # the ingest layer can tell "naabu degraded this run, that alone
        # explains a different endpoint count" apart from an unexplained
        # truncation.
        self.ports_prescoped: bool | None = None

    # ── lifecycle ───────────────────────────────────────────────────────────

    def cancel(self) -> None:
        self._cancelled.set()
        with self._lock:
            running = list(self._processes)
        for process in running:
            if process.poll() is not None:
                continue
            # The whole group: these tools run worker processes, and killing only
            # the parent leaves them querying or probing.
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                process.terminate()

    def _check_cancelled(self) -> None:
        if self._cancelled.is_set():
            raise Cancelled("scan cancelled")

    def _emit(self, phase: str, message: str) -> None:
        self.progress.phase = phase
        self.progress.message = message
        self.progress.note(message)
        if self.on_progress:
            self.on_progress(self.progress)

    # ── the pipeline ────────────────────────────────────────────────────────

    def run(self) -> Path:
        """Execute the scan and return the path to the httpx CSV."""
        missing = tools.missing()
        needed = missing if self.options.subfinder else [
            m for m in missing if m != "subfinder"]
        if needed:
            wrong = [m for m in needed if tools.describe(m).problem]
            absent = [m for m in needed if m not in wrong]
            parts = []
            if absent:
                parts.append(
                    f"{' and '.join(absent)} not found on this machine. "
                    f"Use the Docker image, which bundles both, or install them with: "
                    + "; ".join(tools.HINTS[m] for m in absent))
            parts += [tools.describe(m).problem for m in wrong]
            raise ScanError(" ".join(parts))

        # Imported here, not at module load: `preflight` imports `ScanError`
        # from this module, so importing it at the top would be circular.
        from eaglescope.scan import preflight
        self._emit("preflighting", "Checking DNS and outbound network access")
        preflight.run(self.options)

        directory = Path(self._workdir or tempfile.mkdtemp(prefix="eaglescope-scan-"))
        directory.mkdir(parents=True, exist_ok=True)
        hosts_file = directory / "hosts.txt"
        csv_file = directory / "scan.csv"

        hosts = self._resolve_targets(directory)
        if not hosts:
            if self.options.domains:
                raise EmptyResult(
                    "Subdomain enumeration found nothing for "
                    f"{', '.join(self.options.domains)}. Either the domain "
                    f"isn't live, has no discoverable subdomains, or "
                    f"enumeration's passive sources came up empty — try "
                    f"unticking enumeration to probe the domain itself "
                    f"instead.")
            raise EmptyResult(
                "The address(es) or range(s) given resolved to nothing — "
                "there's nothing there to probe.")

        if (len(hosts) > opts.CONFIRM_ABOVE
                and self.options.approved_hosts < len(hosts)):
            self._emit("awaiting_approval",
                       f"Found {len(hosts)} hosts. Probing them means sending "
                       f"traffic to every one — confirm to continue.")
            raise NeedsApproval(hosts)

        port_pairs = self._port_scan(directory, hosts)
        ports_prescoped = port_pairs is not None
        # Exposed for the ingest layer (executor.py) — it needs to know
        # whether naabu scoped this run's ports or fell back to the whole
        # profile, to tell that apart from a silent truncation.
        self.ports_prescoped = ports_prescoped
        hosts_file.write_text(
            "\n".join(port_pairs if ports_prescoped else hosts) + "\n", encoding="utf-8")
        self._probe(hosts_file, csv_file, ports_prescoped=ports_prescoped)

        if not csv_file.exists() or not csv_file.stat().st_size:
            raise EmptyResult(
                f"httpx probed {len(hosts)} host(s) and none answered. Most "
                f"often this just means nothing is live on the ports this "
                f"profile checks — if you expected a response, check network "
                f"egress from here and that the target is actually reachable.")

        self._collect_evidence(csv_file)
        if self.options.deep_fingerprint:
            self._deep_probe(csv_file)

        # DNS/network analysis and TLS certificate reading are both core, not
        # opt-in — see `_correlate()`. Every scan gets all of it.
        correlation_path = directory / "correlation.json"
        tls_targets = _https_targets_from_csv(csv_file)
        self._correlate(directory, hosts, tls_targets, correlation_path)
        self.artifacts["correlation"] = correlation_path

        return csv_file

    def _provider_config(self) -> str | None:
        """subfinder's provider file, if the operator named one with SUBFINDER_CONFIG
        and it exists. Keyed passive sources are configured there, not here."""
        path = os.environ.get("SUBFINDER_CONFIG", "").strip()
        if not path:
            return None
        if not Path(path).is_file():
            self.progress.note(f"! SUBFINDER_CONFIG is set to {path}, but that file is "
                               "missing, so keyed sources are not used")
            return None
        return path

    def _enumerate(self) -> list[str]:
        """Passive subdomain enumeration across every domain.

        Concurrent, because subfinder takes roughly half a minute per domain and a
        real portfolio runs to hundreds — sequentially that is hours during which
        the UI looks hung. These are read-only queries to third-party passive
        sources, so a bounded pool is polite.
        """
        binary = tools.find("subfinder")
        domains = list(self.options.domains)
        provider = self._provider_config()
        found: set[str] = set()
        done = 0
        lock = threading.Lock()

        def enumerate_one(domain: str) -> set[str]:
            nonlocal done
            if self._cancelled.is_set():
                return set()

            def attempt() -> dict[str, set[str]]:
                seen: dict[str, set[str]] = {}
                for line in self._stream(opts.subfinder_argv(binary, domain, provider)):
                    host, sources = _parse_subfinder_line(line)
                    if host and "." in host and " " not in host:
                        seen.setdefault(host, set()).update(sources)
                return seen

            try:
                seen = retry.call_with_backoff(
                    attempt,
                    attempts=_RETRY_ATTEMPTS,
                    base_delay_s=_RETRY_BASE_DELAY_S,
                    max_delay_s=_RETRY_MAX_DELAY_S,
                    is_cancelled=self._cancelled.is_set,
                    on_retry=lambda n, exc: self.progress.note(
                        f"! subfinder retry {n}/{_RETRY_ATTEMPTS - 1} for "
                        f"{domain}: {exc}"),
                )
            except ScanError as exc:
                self.progress.note_failure(
                    tool="subfinder", target=domain,
                    attempts=_RETRY_ATTEMPTS, error=str(exc))
                seen = {}
            # The domain itself is worth probing even if enumeration missed
            # it, or failed outright after every retry.
            seen.setdefault(domain, set()).add(YOU_ENTERED)
            names = set(seen)

            with lock:
                nonlocal found
                found |= names
                for host, sources in seen.items():
                    self._found_by.setdefault(host, set()).update(sources)
                done += 1
                self.progress.domains_done = done
                self.progress.hosts_found = len(found)
                total = len(found)
            self._emit("enumerating",
                       f"{done} of {len(domains)} domains · {total} hosts so far")
            return names

        workers = max(1, min(opts.ENUMERATION_WORKERS, len(domains)))
        self._emit("enumerating",
                   f"Finding subdomains of {len(domains)} "
                   f"domain{'' if len(domains) == 1 else 's'}"
                   + (f", {workers} at a time" if workers > 1 else ""))

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(enumerate_one, d) for d in domains]
            for future in as_completed(futures):
                if self._cancelled.is_set():
                    for f in futures:
                        f.cancel()
                    break
                try:
                    future.result()
                except ScanError as exc:
                    # One domain failing is not the scan failing. A portfolio of
                    # hundreds will contain a few that error, and discarding every
                    # other result for one of them would be absurd.
                    self.progress.note(f"! {exc}")

        self._check_cancelled()
        if len(found) > opts.MAX_HOSTS:
            raise ScanError(
                f"enumeration returned {len(found)} hosts, more than the "
                f"{opts.MAX_HOSTS} this will probe in one scan")
        return sorted(found)

    def _resolve_targets(self, directory: Path) -> list[str]:
        """Turn whatever the scan was pointed at — domains, bare IPs, CIDR
        ranges, or a mix — into the flat host list httpx probes.

        Domains go through the existing enumeration path unchanged. IPs and
        CIDR ranges are new (v2): a CIDR expands to individual addresses via
        mapcidr, then every address resolves through dnsx PTR so a named
        endpoint reaches httpx wherever one exists — a named endpoint is what
        the rest of the pipeline keys on (`loader._host_from` prefers a name
        over a bare address). An address with no reverse record is still
        probed, just by the address itself.
        """
        domain_hosts: list[str] = []
        self._tag(self.options.domains, YOU_ENTERED)
        if self.options.domains:
            domain_hosts = (self._enumerate() if self.options.subfinder
                            else list(self.options.domains))

        ip_cidr_hosts: list[str] = []
        if self.options.ips or self.options.cidrs:
            ip_cidr_hosts = self._resolve_ip_cidr_targets(directory)
            self._tag(ip_cidr_hosts, YOU_ENTERED)

        # Discovered names join the same set, so a name found twice (by
        # subfinder and by the neighbour sweep, say) is probed once.
        found = self._discover_more(directory, domain_hosts, ip_cidr_hosts)
        # Manual brute force, only when the operator chose it (scan/bruteforce.py).
        brute_hosts = self._brute_force(directory) if self.options.brute_force else set()
        hosts = sorted(set(domain_hosts) | set(ip_cidr_hosts) | set(found) | brute_hosts)
        # A disabled name gets no traffic, whether the operator typed it, subfinder found
        # it, or a sweep turned it up. Dropped before probing and before the size check.
        hosts = [h for h in hosts if not disabled.is_disabled(h, self.disabled)]
        if len(hosts) > opts.MAX_HOSTS:
            raise ScanError(
                f"the targets and what was discovered total {len(hosts)} hosts, "
                f"more than the {opts.MAX_HOSTS} this will probe in one scan")
        return hosts

    def _discover_more(self, directory: Path, domain_hosts: list[str],
                       ip_cidr_hosts: list[str]) -> list[str]:
        """Passive discovery before probing (see scan/discovery.py).

        Returns names only. Neighbour addresses are never probed, and a
        Shodan-reported address is only looked up, never scanned. Names are
        probed only when they sit under this scan's own domains.
        """
        known = {ip for ip in set(self._addresses) | set(self._ptr_cache) if _is_ip(ip)}
        if self.options.domains and (self.options.neighbour_ptr
                                     or self.options.shodan_internetdb):
            known |= self._domain_addresses(directory, domain_hosts)
        found: set[str] = set()
        if self.options.neighbour_ptr:
            neighbours = self._sweep_neighbours(directory, known)
            self._tag(neighbours, NEIGHBOUR_PTR)
            found |= neighbours
        if self.options.shodan_internetdb:
            shodan_names = self._lookup_internetdb(known)
            self._tag(shodan_names, SHODAN)
            found |= shodan_names
        if self.options.domains and self.options.wayback:
            found |= self._wayback_names(directory)
        if self.options.domains and self.options.saas_dns:
            self._saas_footprint(directory)
        if self.options.domains and self.options.email_auth:
            self._email_auth(directory)
        if self.options.domains and self.options.permutations:
            found |= self._permutations(directory, domain_hosts)
        return sorted(found)

    def _wildcard_addresses(self, binary: str, directory: Path, domain: str,
                            index: int) -> set[str]:
        """The addresses a wildcard zone answers with. Three random labels that cannot
        be real hosts are resolved; whatever they return is the wildcard set."""
        probes = [f"{secrets.token_hex(8)}.{domain}" for _ in range(3)]
        path = directory / f"wildcard_probe_{index}.txt"
        path.write_text("\n".join(probes) + "\n", encoding="utf-8")
        addresses: set[str] = set()
        for line in self._stream(opts.dnsx_resolve_argv(binary, input_path=str(path))):
            record = _json_record(line)
            addresses.update(str(a) for a in (record or {}).get("a") or [])
        return addresses

    def _brute_force(self, directory: Path) -> set[str]:
        """OPT-IN, MANUAL, ACTIVE: DNS guesses from the operator's wordlist under
        each domain the operator typed. Every guess is a DNS query, rate-limited.
        Names found are probed like any other, and only those under the domain."""
        from eaglescope.scan import bruteforce
        try:
            words = bruteforce.load_wordlist(self.options.brute_wordlist)
        except bruteforce.WordlistError as exc:
            raise ScanError(f"brute force: {exc}") from None
        return self._guess_names(
            directory, dict.fromkeys(self.options.domains, words), title="brute force",
            rate=self.options.brute_rate, stem="brute_words", tag=BRUTE_FORCE)

    def _permutations(self, directory: Path, domain_hosts: list[str]) -> set[str]:
        """OPT-IN, ACTIVE: names built from the labels already known under each typed
        domain (dev-api, api-old, ...), tried as DNS queries at a fixed rate."""
        status = self._discovery["permutations"]
        status["skip_reason"] = ""
        known = [h for h in domain_hosts if not _is_ip(h)]
        words = {d: discovery.permutation_words(discovery.labels_under(d, known))
                 for d in self.options.domains}
        found = self._guess_names(
            directory, words, title="name permutations", rate=discovery.PERMUTATION_RATE,
            stem="permutations", tag=PERMUTATION)
        status.update(ran=True, inputs=len(self.options.domains), outputs=len(found))
        return found

    def _guess_names(self, directory: Path, words_by_domain: dict[str, list[str]], *,
                     title: str, rate: int, stem: str, tag: str) -> set[str]:
        """Resolve guessed labels under each domain. Wildcard answers are dropped,
        and every name kept is tagged `tag` (shown as "found by")."""
        binary = tools.find("dnsx")
        if not binary:
            self.progress.note(f"! {title} needs dnsx, which is not installed here, "
                               "so no names were guessed")
            return set()
        found: set[str] = set()
        for index, (domain, words) in enumerate(words_by_domain.items()):
            if not words:
                continue
            self._check_cancelled()
            self._emit("enumerating",
                       f"{title[:1].upper() + title[1:]}: {len(words)} names under {domain} "
                       f"at {rate} a second")
            path = directory / f"{stem}_{index}.txt"
            path.write_text("\n".join(words) + "\n", encoding="utf-8")
            try:
                wildcard = self._wildcard_addresses(binary, directory, domain, index)
                if wildcard:
                    self.progress.note(
                        f"! {domain} answers random names (wildcard DNS). Guesses that "
                        f"resolve only to {', '.join(sorted(wildcard))} are dropped.")
                dropped = 0
                for line in self._stream(opts.dnsx_bruteforce_argv(
                        binary, domain=domain, wordlist=str(path), rate=rate)):
                    record = _json_record(line)
                    if not record:
                        continue
                    name = str(record.get("host", "")).strip().lower().rstrip(".")
                    if not (name and (name == domain or name.endswith("." + domain))):
                        continue
                    answers = {str(a) for a in record.get("a") or []}
                    if wildcard and answers <= wildcard:
                        dropped += 1
                        continue
                    found.add(name)
                if dropped:
                    self.progress.note(f"  dropped {dropped} wildcard answers under {domain}")
            except ScanError as exc:
                self.progress.note_failure(tool="dnsx", target=f"{domain} ({title})",
                                           attempts=1, error=str(exc))
        self._tag(found, tag)
        return found

    def _wayback_names(self, directory: Path) -> set[str]:
        """OPT-IN, PASSIVE FOR THE TARGET: old URLs under each typed domain from the
        Internet Archive. The archive receives the domain. A name is kept only if it
        still has DNS (an address or a CNAME), so nothing dead is probed."""
        status = self._discovery["wayback"]
        status["skip_reason"] = ""
        found: set[str] = set()
        for domain in self.options.domains:
            self._check_cancelled()
            self._emit("enumerating", f"Wayback Machine: old URLs under {domain}")
            try:
                names, truncated = discovery.wayback_names(domain)
            except discovery.DiscoveryError as exc:
                self.progress.note_failure(tool="wayback", target=domain, attempts=1,
                                           error=str(exc))
                continue
            if truncated:
                self.progress.note(f"! the archive holds {discovery.WAYBACK_ROW_LIMIT} or more "
                                   f"URLs under {domain}; the rest were not read")
            found |= names
        resolved = self._keep_resolving(directory, found, stem="wayback")
        self._tag(resolved, WAYBACK)
        status.update(ran=True, inputs=len(self.options.domains), outputs=len(resolved))
        return resolved

    def _keep_resolving(self, directory: Path, names: set[str], *, stem: str) -> set[str]:
        """Names that still have DNS: an address, or a CNAME (which can dangle). DNS
        queries only; the target receives nothing."""
        names = sorted(n for n in names if not _is_ip(n))
        binary = tools.find("dnsx")
        if not names:
            return set()
        if not binary:
            self.progress.note("! archived names could not be checked, because dnsx is not "
                               "installed here, so none were probed")
            return set()
        path = directory / f"{stem}_resolve.txt"
        path.write_text("\n".join(names) + "\n", encoding="utf-8")
        kept: set[str] = set()
        try:
            for line in self._stream(opts.dnsx_resolve_argv(binary, input_path=str(path))):
                record = _json_record(line) or {}
                host = discovery.normalise_name(record.get("host", ""))
                if host and (record.get("a") or record.get("aaaa") or record.get("cname")):
                    kept.add(host)
        except ScanError as exc:
            self.progress.note_failure(tool="dnsx", target=f"{stem} names", attempts=1,
                                       error=str(exc))
            return set()
        dropped = len(names) - len(kept)
        if dropped:
            self.progress.note(f"  {dropped} archived name(s) no longer resolve and were not probed")
        return kept

    def _email_auth(self, directory: Path) -> None:
        """OPT-IN, DNS ONLY: the SPF, DKIM and DMARC records of each typed domain. The queries
        go to the domain's own name servers. Nothing connects to a web or mail server."""
        status = self._discovery["email_auth"]
        status["skip_reason"] = ""
        binary = tools.find("dnsx")
        domains = list(self.options.domains)
        if not binary:
            status.update(ran=True, skip_reason="dnsx is not installed here")
            self.progress.note("! the email check needs dnsx, which is not installed here")
            return
        self._emit("enumerating", f"Reading SPF, DKIM and DMARC records of {len(domains)} domain(s)")
        names = sorted({name for domain in domains for name in email_auth.query_names(domain)})
        path = directory / "email_names.txt"
        path.write_text("\n".join(names) + "\n", encoding="utf-8")
        answers: dict[str, list[str]] = {}
        try:
            for line in self._stream(opts.dnsx_records_argv(binary, input_path=str(path))):
                record = _json_record(line) or {}
                name = discovery.normalise_name(record.get("host", ""))
                if name:
                    answers[name] = [str(t) for t in (record.get("txt") or [])]
        except ScanError as exc:
            self.progress.note_failure(tool="dnsx", target="SPF, DKIM and DMARC records", attempts=1,
                                       error=str(exc))
        for domain in domains:
            domain_answers = {name: answers[name] for name in email_auth.query_names(domain)
                              if name in answers}
            self._email[domain.lower()] = email_auth.build(domain, domain_answers)
        status.update(ran=True, inputs=len(domains), outputs=len(self._email))

    def _saas_footprint(self, directory: Path) -> None:
        """OPT-IN, DNS ONLY: the TXT and MX records of each typed domain, read for the
        cloud services they name. Stored per domain; names are not added to the scan."""
        status = self._discovery["saas_dns"]
        status["skip_reason"] = ""
        binary = tools.find("dnsx")
        domains = list(self.options.domains)
        if not binary:
            status.update(ran=True, skip_reason="dnsx is not installed here")
            self.progress.note("! the cloud-service check needs dnsx, which is not installed here")
            return
        self._emit("enumerating", f"Reading TXT and MX records of {len(domains)} domain(s)")
        path = directory / "saas_domains.txt"
        path.write_text("\n".join(domains) + "\n", encoding="utf-8")
        try:
            for line in self._stream(opts.dnsx_records_argv(binary, input_path=str(path))):
                record = _json_record(line) or {}
                host = discovery.normalise_name(record.get("host", ""))
                services = discovery.saas_footprint(record.get("txt") or [], record.get("mx") or [])
                if host and services:
                    self._saas[host] = services
        except ScanError as exc:
            self.progress.note_failure(tool="dnsx", target="TXT and MX records", attempts=1,
                                       error=str(exc))
        status.update(ran=True, inputs=len(domains), outputs=len(self._saas))

    def _tag(self, names, source: str) -> None:
        """Record that these names came from `source` (see `_found_by`)."""
        for name in names:
            if name:
                self._found_by.setdefault(str(name).strip().lower(), set()).add(source)

    def _domain_addresses(self, directory: Path, names: list[str]) -> set[str]:
        """The addresses the scan's own domains resolve to. Needed so the
        neighbour sweep and Shodan lookup know which /24s are ours."""
        names = [n for n in names if not _is_ip(n)]
        binary = tools.find("dnsx")
        if not names or not binary:
            return set()
        path = directory / "discover_domains.txt"
        path.write_text("\n".join(names) + "\n", encoding="utf-8")

        def attempt() -> list[dict]:
            records = []
            for line in self._stream(opts.dnsx_resolve_argv(binary, input_path=str(path))):
                rec = _parse_json_line(line)
                if rec is not None:
                    records.append(rec)
            return records

        try:
            records = retry.call_with_backoff(
                attempt, attempts=_RETRY_ATTEMPTS, base_delay_s=_RETRY_BASE_DELAY_S,
                max_delay_s=_RETRY_MAX_DELAY_S, is_cancelled=self._cancelled.is_set,
                on_retry=lambda n, exc: self.progress.note(
                    f"! dnsx retry {n}/{_RETRY_ATTEMPTS - 1} (discovery): {exc}"))
        except ScanError as exc:
            self.progress.note_failure(
                tool="dnsx", target=f"{len(names)} domain(s) (discovery)",
                attempts=_RETRY_ATTEMPTS, error=str(exc))
            return set()
        ips: set[str] = set()
        for rec in records:
            for ip in (rec.get("a") or []) + (rec.get("aaaa") or []):
                if _is_ip(str(ip)):
                    ips.add(str(ip))
        return ips

    def _sweep_neighbours(self, directory: Path, known: set[str]) -> set[str]:
        status = self._discovery["neighbour_ptr"]
        status["skip_reason"] = ""
        binary = tools.find("dnsx")
        if not binary:
            status["skip_reason"] = f"dnsx not found — {tools.HINTS['dnsx']}"
            return set()
        candidates = discovery.neighbour_candidates(known)
        if not candidates:
            status.update(ran=True, skip_reason="no neighbouring addresses to check")
            return set()
        path = directory / "neighbours_ip.txt"
        path.write_text("\n".join(candidates) + "\n", encoding="utf-8")
        self._emit("resolving_targets",
                   f"Checking {len(candidates)} neighbouring address(es) by reverse DNS "
                   "(DNS only, nothing is sent to them)")

        def attempt() -> list[dict]:
            records = []
            for line in self._stream(opts.dnsx_ptr_argv(binary, input_path=str(path))):
                rec = _parse_json_line(line)
                if rec is not None:
                    records.append(rec)
            return records

        try:
            records = retry.call_with_backoff(
                attempt, attempts=_RETRY_ATTEMPTS, base_delay_s=_RETRY_BASE_DELAY_S,
                max_delay_s=_RETRY_MAX_DELAY_S, is_cancelled=self._cancelled.is_set,
                on_retry=lambda n, exc: self.progress.note(
                    f"! dnsx retry {n}/{_RETRY_ATTEMPTS - 1} (neighbours): {exc}"))
        except ScanError as exc:
            self.progress.note_failure(
                tool="dnsx", target=f"{len(candidates)} neighbouring address(es)",
                attempts=_RETRY_ATTEMPTS, error=str(exc))
            status.update(ran=False, skip_reason=str(exc))
            return set()

        found: set[str] = set()
        seen: set[tuple[str, str]] = set()
        for rec in records:
            ip = str(rec.get("host") or "").strip()
            for raw_name in rec.get("ptr") or []:
                name = discovery.normalise_name(raw_name)
                if not ip or not name or (ip, name) in seen:
                    continue
                seen.add((ip, name))
                inside = discovery.in_scope(name, self.options.domains)
                self._neighbours.append({"ip": ip, "ptr": name, "in_scope": inside})
                if inside:
                    found.add(name)
        status.update(ran=True, inputs=len(candidates), outputs=len(self._neighbours))
        return found

    def _lookup_internetdb(self, known: set[str]) -> set[str]:
        status = self._discovery["shodan_internetdb"]
        status["skip_reason"] = ""
        addresses = sorted(known)
        if not addresses:
            status.update(ran=True, skip_reason="no addresses to look up")
            return set()
        if len(addresses) > discovery.SHODAN_LOOKUP_LIMIT:
            status["skip_reason"] = (f"looked up the first "
                                     f"{discovery.SHODAN_LOOKUP_LIMIT} of {len(addresses)} addresses")
            addresses = addresses[:discovery.SHODAN_LOOKUP_LIMIT]
        self._emit("resolving_targets",
                   f"Asking Shodan InternetDB about {len(addresses)} of your address(es)")

        found: set[str] = set()
        failures = 0
        first_error = ""
        for ip in addresses:
            if self._cancelled.is_set():
                break
            try:
                data = discovery.internetdb_lookup(ip)
            except discovery.DiscoveryError as exc:
                failures += 1
                first_error = first_error or str(exc)
                if failures >= 5:
                    break
                continue
            if data is None:
                continue
            self._shodan[ip] = data
            for name in data["hostnames"]:
                if discovery.in_scope(name, self.options.domains):
                    found.add(name)
        if failures:
            self.progress.note_failure(
                tool="InternetDB", target=f"{failures} lookup(s)",
                attempts=1, error=first_error)
            status["skip_reason"] = first_error
        status.update(ran=failures < len(addresses), inputs=len(addresses),
                      outputs=len(self._shodan))
        return found

    def _resolve_ip_cidr_targets(self, directory: Path) -> list[str]:
        addresses: list[str] = list(self.options.ips)

        if self.options.cidrs:
            binary = tools.find("mapcidr")
            if not binary:
                raise ScanError(
                    "mapcidr not found on this machine, and this scan targets "
                    f"one or more address ranges. Use the Docker image, which "
                    f"bundles it, or install it with: {tools.HINTS['mapcidr']}")
            cidr_file = directory / "targets_cidr.txt"
            cidr_file.write_text("\n".join(self.options.cidrs) + "\n",
                                 encoding="utf-8")
            self._emit("resolving_targets",
                       f"Expanding {len(self.options.cidrs)} address range(s)")
            expanded = {
                line.strip() for line in
                self._stream(opts.mapcidr_expand_argv(binary, input_path=str(cidr_file)))
                if line.strip()
            }
            addresses.extend(sorted(expanded))
            if len(addresses) > opts.MAX_HOSTS:
                raise ScanError(
                    f"the expanded address ranges total {len(addresses)} "
                    f"addresses, more than the {opts.MAX_HOSTS} this will "
                    f"probe in one scan")

        addresses = sorted(set(addresses))
        self._addresses = addresses
        if not addresses:
            return []

        binary = tools.find("dnsx")
        if not binary:
            # Not fatal: an address with no reverse-DNS lookup is still a
            # perfectly probeable target, just by the address itself.
            self.progress.note(
                "dnsx not found — probing addresses directly, without "
                "reverse-DNS names")
            return addresses

        ip_file = directory / "targets_ip.txt"
        ip_file.write_text("\n".join(addresses) + "\n", encoding="utf-8")
        self._emit("resolving_targets",
                   f"Looking up reverse DNS for {len(addresses)} address(es)")

        ptr_by_ip: dict[str, str] = {}
        for line in self._stream(opts.dnsx_ptr_argv(binary, input_path=str(ip_file))):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            ip = record.get("host")
            ptr = record.get("ptr") or []
            if ip and ptr:
                ptr_by_ip[ip] = str(ptr[0]).rstrip(".").lower()

        # Stashed rather than discarded: the correlate step's dns_reverse
        # collector reuses this instead of looking the same IPs up again.
        self._ptr_cache.update(ptr_by_ip)
        return sorted({ptr_by_ip.get(ip, ip) for ip in addresses})

    def _port_scan(self, directory: Path, hosts: list[str]) -> list[str] | None:
        """Scan `hosts` for open ports (naabu) so httpx only probes
        confirmed-open `host:port` pairs instead of every host across the
        whole port profile. Returns `None` (not an empty list) when naabu
        can't run at all — the caller's signal to fall back to today's
        behaviour: probe `hosts` directly, letting httpx's own `-ports`
        flag try the whole profile. An empty list is a real result (naabu
        ran, found nothing open) and stays distinct from that fallback.
        """
        binary = tools.find("naabu")
        if not binary:
            self.progress.activity["naabu"] = {"state": "skipped"}
            self.progress.note(
                "naabu not found — probing every host across the whole "
                "port profile, without a fast open-port pre-filter")
            return None

        path = directory / "targets_ports.txt"
        path.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        argv = opts.naabu_argv(binary, self.options, input_path=str(path))
        ports = opts.resolve_profile(self.options.profile)["ports"]
        self.progress.activity["naabu"] = {
            "state": "running",
            "command": describe_command(argv),
            "ports": [str(p) for p in sorted(set(ports))],
            "hosts": len(hosts),
            "open_by_port": {},
        }
        self._emit("port_scanning", f"Scanning {len(hosts)} host(s) for open ports "
                   f"on {len(set(ports))} port(s)")

        def attempt() -> set[str]:
            pairs: set[str] = set()
            # A retry starts its count again, so a number never double-counts.
            open_by_port: dict[str, int] = {}
            self.progress.activity["naabu"]["open_by_port"] = open_by_port
            for line in self._stream(argv):
                rec = _parse_json_line(line)
                if rec is None:
                    continue
                host = rec.get("host") or rec.get("ip")
                port = rec.get("port")
                if host and port:
                    if f"{host}:{port}" not in pairs:
                        open_by_port[str(port)] = open_by_port.get(str(port), 0) + 1
                    pairs.add(f"{host}:{port}")
            return pairs

        try:
            pairs = retry.call_with_backoff(
                attempt,
                attempts=_RETRY_ATTEMPTS,
                base_delay_s=_RETRY_BASE_DELAY_S,
                max_delay_s=_RETRY_MAX_DELAY_S,
                is_cancelled=self._cancelled.is_set,
                on_retry=lambda n, exc: self.progress.note(
                    f"! naabu retry {n}/{_RETRY_ATTEMPTS - 1}: {exc}"),
            )
        except ScanError as exc:
            self.progress.activity["naabu"]["state"] = "failed"
            self.progress.note_failure(
                tool="naabu", target=f"{len(hosts)} host(s)",
                attempts=_RETRY_ATTEMPTS, error=str(exc))
            self.progress.note(f"! naabu: {exc} — probing every host across "
                               f"the whole port profile instead")
            return None

        found = self.progress.activity["naabu"]["open_by_port"]
        self.progress.activity["naabu"]["state"] = "done"
        self.progress.note(f"naabu: {len(pairs)} open host:port pair(s); open ports "
                           f"{_ports_label(found)}")
        # Kept for the sidecar: every open host:port, web or not. Discovery used these only to
        # choose the HTTP probes and then threw them away.
        self._open_pairs = sorted(pairs)
        return sorted(pairs)

    def _correlate(self, directory: Path, hosts: list[str], tls_targets: list[str],
                   out_path: Path) -> None:
        """DNS and network analysis (dnsx, mapcidr) and TLS certificate
        reading (tlsx). Always runs, for every target kind and every scan —
        an IP/CIDR-only scan gets exactly the same analysis a domain scan
        does, nothing here is gated behind an opt-in checkbox. Writes one
        self-describing JSON sidecar alongside the httpx CSV. A tool being
        absent or a single step failing is recorded here and skipped — never
        allowed to fail a scan that has already succeeded at probing.
        """
        sidecar: dict = {
            "schema": 1,
            "reference_time": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.progress.started_at)),
            "collectors": {}, "dns": [], "ptr": [], "tls": [],
            "cidrs": {"aggregated": []}, "scan_cidrs": list(self.options.cidrs),
            "scan_domains": list(self.options.domains),
        }
        self._emit("correlating", "Analysing DNS and network data")

        domain_like = [h for h in hosts if not _is_ip(h)]
        # Includes `self._ptr_cache` keys, not just IP-shaped `hosts`/
        # `options.ips`: a CIDR-expanded address that got renamed to a PTR
        # hostname with no forward A record of its own (a generic ISP/
        # hosting reverse-DNS label, e.g. `*.static.provider.net`) is neither
        # IP-shaped in `hosts` nor recoverable via `dnsx_ips` — without this,
        # its already-fetched PTR record silently never reaches the sidecar.
        target_ips = ({h for h in hosts if _is_ip(h)} | set(self.options.ips)
                      | set(self._ptr_cache))
        dnsx_binary = tools.find("dnsx")
        dnsx_ips: set[str] = set()
        dnsx_inputs = dnsx_outputs = 0
        dnsx_ran = False
        dnsx_skip = ""

        if not dnsx_binary:
            dnsx_skip = f"dnsx not found — {tools.HINTS['dnsx']}"
        else:
            if domain_like:
                path = directory / "correlate_domains.txt"
                path.write_text("\n".join(domain_like) + "\n", encoding="utf-8")

                def resolve_attempt() -> list[dict]:
                    records = []
                    for line in self._stream(
                            opts.dnsx_resolve_argv(dnsx_binary, input_path=str(path))):
                        rec = _parse_json_line(line)
                        if rec is not None:
                            records.append(rec)
                    return records

                try:
                    records = retry.call_with_backoff(
                        resolve_attempt,
                        attempts=_RETRY_ATTEMPTS,
                        base_delay_s=_RETRY_BASE_DELAY_S,
                        max_delay_s=_RETRY_MAX_DELAY_S,
                        is_cancelled=self._cancelled.is_set,
                        on_retry=lambda n, exc: self.progress.note(
                            f"! dnsx retry {n}/{_RETRY_ATTEMPTS - 1} (resolve): {exc}"),
                    )
                    for rec in records:
                        sidecar["dns"].append(rec)
                        dnsx_outputs += 1
                        dnsx_ips.update(str(ip) for ip in (rec.get("a") or []))
                        dnsx_ips.update(str(ip) for ip in (rec.get("aaaa") or []))
                    dnsx_inputs += len(domain_like)
                    dnsx_ran = True
                except ScanError as exc:
                    self.progress.note_failure(
                        tool="dnsx", target=f"{len(domain_like)} domain(s) (resolve)",
                        attempts=_RETRY_ATTEMPTS, error=str(exc))
                    dnsx_skip = str(exc)

            reverse_ips = sorted(dnsx_ips | target_ips)
            if reverse_ips:
                # Target-resolution already PTR-looked-up every bare IP/CIDR
                # target before probing (`_resolve_ip_cidr_targets`) — reuse
                # that answer instead of asking dnsx the same question again.
                cached = [ip for ip in reverse_ips if ip in self._ptr_cache]
                to_query = [ip for ip in reverse_ips if ip not in self._ptr_cache]
                for ip in cached:
                    sidecar["ptr"].append({"host": ip, "ptr": [self._ptr_cache[ip]]})
                    dnsx_outputs += 1
                dnsx_inputs += len(cached)
                if cached:
                    dnsx_ran = True
                if to_query:
                    path = directory / "correlate_ips.txt"
                    path.write_text("\n".join(to_query) + "\n", encoding="utf-8")

                    def ptr_attempt() -> list[dict]:
                        records = []
                        for line in self._stream(
                                opts.dnsx_ptr_argv(dnsx_binary, input_path=str(path))):
                            rec = _parse_json_line(line)
                            if rec is not None:
                                records.append(rec)
                        return records

                    try:
                        records = retry.call_with_backoff(
                            ptr_attempt,
                            attempts=_RETRY_ATTEMPTS,
                            base_delay_s=_RETRY_BASE_DELAY_S,
                            max_delay_s=_RETRY_MAX_DELAY_S,
                            is_cancelled=self._cancelled.is_set,
                            on_retry=lambda n, exc: self.progress.note(
                                f"! dnsx retry {n}/{_RETRY_ATTEMPTS - 1} (ptr): {exc}"),
                        )
                        for rec in records:
                            sidecar["ptr"].append(rec)
                            dnsx_outputs += 1
                        dnsx_inputs += len(to_query)
                        dnsx_ran = True
                    except ScanError as exc:
                        self.progress.note_failure(
                            tool="dnsx", target=f"{len(to_query)} address(es) (ptr)",
                            attempts=_RETRY_ATTEMPTS, error=str(exc))
                        dnsx_skip = dnsx_skip or str(exc)

        sidecar["collectors"]["dnsx"] = {
            "version": tools.describe("dnsx").version, "ran": dnsx_ran,
            "skip_reason": dnsx_skip, "inputs": dnsx_inputs, "outputs": dnsx_outputs,
        }

        sidecar["collectors"]["mapcidr"] = self._run_mapcidr_aggregate(
            directory, sorted(set(self.options.cidrs) | dnsx_ips | target_ips), sidecar)

        sidecar["collectors"]["tlsx"] = self._run_tlsx(directory, tls_targets, sidecar)

        # Passive discovery (scan/discovery.py). Neighbour records keep their
        # in_scope flag, so ingest can tell a probed name from a bystander.
        sidecar["collectors"].update(self._discovery)
        sidecar["neighbours"] = list(self._neighbours)
        sidecar["shodan"] = dict(self._shodan)
        sidecar["saas"] = dict(self._saas)
        sidecar["email_auth"] = dict(self._email)
        sidecar["collectors"]["evidence"] = self._evidence_status
        sidecar["collectors"]["deep_fingerprint"] = self._deep_status
        sidecar["components"] = list(self._components)
        sidecar["screenshots"] = dict(self._screenshots)
        sidecar["found_by"] = {h: sorted(v) for h, v in self._found_by.items()}
        sidecar["rendered_titles"] = dict(self._rendered_titles)

        # Always on: newly-discovered cert-SAN names are surfaced downstream
        # (ingest/correlate.py) — still recorded, not auto-probed, so probing
        # an unnamed name stays consent-based via the next scan's approval.
        sidecar["cert_discovery_enabled"] = True

        # Hostnames that exist ONLY because a bare IP/CIDR target had no name
        # of its own and got one via reverse-DNS fallback — see
        # `ingest/correlate.py::domains_from_records` for why these must not
        # silently count as "ours".
        sidecar["ptr_resolved_hosts"] = sorted(set(self._ptr_cache.values()))
        sidecar["open_ports"] = _open_port_records(getattr(self, "_open_pairs", []))

        out_path.write_text(json.dumps(sidecar), encoding="utf-8")

    def _run_mapcidr_aggregate(self, directory: Path, cidr_input: list[str],
                               sidecar: dict) -> dict:
        binary = tools.find("mapcidr")
        if not binary:
            return {"version": "", "ran": False,
                    "skip_reason": f"mapcidr not found — {tools.HINTS['mapcidr']}",
                    "inputs": 0, "outputs": 0}
        if not cidr_input:
            return {"version": tools.describe("mapcidr").version, "ran": False,
                    "skip_reason": "nothing to aggregate", "inputs": 0, "outputs": 0}
        path = directory / "correlate_cidrs.txt"
        path.write_text("\n".join(cidr_input) + "\n", encoding="utf-8")

        def attempt() -> list[str]:
            return [
                line.strip() for line in
                self._stream(opts.mapcidr_aggregate_argv(binary, input_path=str(path)))
                if line.strip()
            ]

        try:
            aggregated = retry.call_with_backoff(
                attempt,
                attempts=_RETRY_ATTEMPTS,
                base_delay_s=_RETRY_BASE_DELAY_S,
                max_delay_s=_RETRY_MAX_DELAY_S,
                is_cancelled=self._cancelled.is_set,
                on_retry=lambda n, exc: self.progress.note(
                    f"! mapcidr retry {n}/{_RETRY_ATTEMPTS - 1}: {exc}"),
            )
        except ScanError as exc:
            self.progress.note_failure(
                tool="mapcidr", target=f"{len(cidr_input)} entr{'y' if len(cidr_input) == 1 else 'ies'}",
                attempts=_RETRY_ATTEMPTS, error=str(exc))
            return {"version": tools.describe("mapcidr").version, "ran": False,
                    "skip_reason": str(exc), "inputs": len(cidr_input), "outputs": 0}
        sidecar["cidrs"]["aggregated"] = aggregated
        return {"version": tools.describe("mapcidr").version, "ran": True,
                "skip_reason": "", "inputs": len(cidr_input), "outputs": len(aggregated)}

    def _run_tlsx(self, directory: Path, tls_targets: list[str], sidecar: dict) -> dict:
        """`tls_targets` is httpx's own live, `scheme=="https"` `host:port`
        pairs (`_https_targets_from_csv`) — not the original target list.
        httpx already found out for real which host:ports speak TLS, which
        is more accurate than guessing from a port number or naabu's own
        (unreliable — confirmed against the real binary) `tls` field.
        """
        binary = tools.find("tlsx")
        if not binary:
            return {"version": "", "ran": False,
                    "skip_reason": f"tlsx not found — {tools.HINTS['tlsx']}",
                    "inputs": 0, "outputs": 0}
        if not tls_targets:
            return {"version": tools.describe("tlsx").version, "ran": False,
                    "skip_reason": "no live https endpoints to read", "inputs": 0, "outputs": 0}
        path = directory / "correlate_tls.txt"
        path.write_text("\n".join(tls_targets) + "\n", encoding="utf-8")

        def attempt() -> list[dict]:
            records = []
            for line in self._stream(opts.tlsx_argv(binary, self.options, input_path=str(path))):
                rec = _parse_json_line(line)
                if rec is not None:
                    records.append(rec)
            return records

        try:
            records = retry.call_with_backoff(
                attempt,
                attempts=_RETRY_ATTEMPTS,
                base_delay_s=_RETRY_BASE_DELAY_S,
                max_delay_s=_RETRY_MAX_DELAY_S,
                is_cancelled=self._cancelled.is_set,
                on_retry=lambda n, exc: self.progress.note(
                    f"! tlsx retry {n}/{_RETRY_ATTEMPTS - 1}: {exc}"),
            )
        except ScanError as exc:
            self.progress.note_failure(
                tool="tlsx", target=f"{len(tls_targets)} target(s)",
                attempts=_RETRY_ATTEMPTS, error=str(exc))
            return {"version": tools.describe("tlsx").version, "ran": False,
                    "skip_reason": str(exc), "inputs": len(tls_targets), "outputs": 0}
        for rec in records:
            sidecar["tls"].append(rec)
        return {"version": tools.describe("tlsx").version, "ran": True,
                "skip_reason": "", "inputs": len(tls_targets), "outputs": len(records)}

    def _probe(self, hosts_file: Path, csv_file: Path, *, ports_prescoped: bool = False) -> None:
        binary = tools.find("httpx")
        # Raw responses and screenshots go to evidence/ beside the CSV.
        argv = opts.httpx_argv(binary, self.options,
                               input_path=str(hosts_file),
                               output_path=str(csv_file),
                               ports_prescoped=ports_prescoped,
                               store_dir=str(csv_file.parent / "evidence"),
                               browser=bool(tools.browser()))
        if self.options.screenshots and not tools.browser():
            self.progress.note("screenshots were requested, but no Chromium is "
                               "installed here, so none were taken")
        total = sum(1 for _ in hosts_file.open(encoding="utf-8"))
        self.progress.hosts_total = total
        self.progress.activity["httpx"] = {
            "state": "running",
            "command": describe_command(argv),
            "hosts": total,
            "mode": ("only the host:port pairs naabu found open" if ports_prescoped
                     else "every host on the profile's ports"),
            "ports": None if ports_prescoped else
                     [str(p) for p in sorted(set(opts.resolve_profile(
                         self.options.profile)["ports"]))],
        }
        self._emit("probing",
                   f"Probing {total} open host:port pair(s) found by naabu"
                   if ports_prescoped else
                   f"Probing {total} host(s) on the "
                   f"{opts.resolve_profile(self.options.profile)['label']} profile")

        # httpx writes results to the output file; with -silent it prints nothing
        # to stdout. So progress comes from watching the file grow, which is the
        # only signal there is.
        watcher = threading.Thread(target=self._watch_output, args=(csv_file,),
                                   daemon=True)
        watcher.start()
        failure: ScanError | None = None
        try:
            for _line in self._stream(argv):
                pass
        except ScanError as exc:
            # httpx exiting non-zero does not mean it produced nothing. Keep what
            # it wrote and report the error as a warning — discarding thousands of
            # good rows because of one unsupported flag is the wrong trade.
            failure = exc
        finally:
            self._probe_done.set()
            watcher.join(timeout=3)

        written = _count_rows(csv_file)
        # A signal-killed httpx (ProcessKilled — see `_stream`) is always a
        # real failure, however many rows it wrote before dying: the process
        # didn't choose to stop, so there is no way to tell "that's genuinely
        # everything live" from "it got cut off after host #50 of 300". A
        # plain nonzero self-exit with partial rows is left as-is below —
        # that's the "one unsupported flag shouldn't cost the whole run" case
        # this function's own comment already documents.
        if failure is not None and (not written or isinstance(failure, ProcessKilled)):
            self.progress.activity["httpx"]["state"] = "failed"
            raise failure
        if failure is not None:
            self.progress.note(f"! {failure} — keeping the {written} row(s) it "
                               f"did write")

        self.progress.endpoints_found = _count_rows(csv_file)
        self.progress.activity["httpx"]["state"] = "done"
        self._emit("probing",
                   f"Probe finished — {self.progress.endpoints_found} live "
                   f"endpoint(s) across {total} host(s)")

    def _collect_evidence(self, csv_file: Path) -> None:
        """Read what each endpoint returned, passively (no requests).

        Headers, cookie names and page markup come from the raw response httpx
        stored, and screenshot locations from its CSV. The raw responses are
        deleted once read, so only the extracted facts are kept.
        """
        from eaglescope.config import DEFAULT_CONFIG_DIR
        evidence_dir = csv_file.parent / "evidence"
        status = self._evidence_status
        status["ran"] = True
        rules = evidence.load_rules(DEFAULT_CONFIG_DIR)
        with csv_file.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                host, port = _endpoint_key(row.get("url") or "")
                if not host:
                    continue
                raw_path = (row.get("stored_response_path") or "").strip()
                if raw_path and Path(raw_path).is_file():
                    text = Path(raw_path).read_text(encoding="utf-8", errors="replace")
                    headers, body = evidence.parse_stored_response(text)
                    for comp in evidence.response_components(headers, body, rules):
                        self._add_component(host, port, comp)
                # httpx's headless pass returns the page after its JavaScript
                # ran, in the same CSV row, so this costs no extra request. Client-
                # rendered apps often have no title or markers in the first response.
                rendered = (row.get("headless_body") or "").strip()
                if rendered:
                    title = evidence.page_title(rendered)
                    if title:
                        self._rendered_titles[f"{host}|{port}"] = title
                    for comp in evidence.response_components([], rendered, rules):
                        self._add_component(host, port, replace(
                            comp, source=f"rendered page, {comp.source}"))
                shot = (row.get("screenshot_path") or "").strip()
                if shot and Path(shot).is_file():
                    try:
                        rel = Path(shot).relative_to(evidence_dir).as_posix()
                    except ValueError:
                        rel = ""
                    if rel:
                        self._screenshots[f"{host}|{port}"] = rel
        status["outputs"] = len(self._components)
        # The raw responses have been read. Keeping them would store every page
        # the scan saw, so they go now.
        shutil.rmtree(evidence_dir / "response", ignore_errors=True)

    def _add_component(self, host: str, port: int, comp: evidence.Component) -> None:
        self._components.append({
            "host": host, "port": port, "kind": comp.kind, "name": comp.name,
            "version": comp.version, "source": comp.source, "evidence": comp.evidence,
        })

    def _deep_probe(self, csv_file: Path) -> None:
        """OPT-IN, ACTIVE: one GET per published probe path per live endpoint."""
        from eaglescope.config import DEFAULT_CONFIG_DIR
        status = self._deep_status
        status["skip_reason"] = ""
        bases: dict[str, tuple[str, int]] = {}
        with csv_file.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                try:
                    code = int(row.get("status_code") or 0)
                except ValueError:
                    code = 0
                if not 200 <= code < 300:
                    continue
                parts = urlsplit(row.get("url") or "")
                if not parts.hostname or parts.scheme not in ("http", "https"):
                    continue
                base = f"{parts.scheme}://{parts.netloc}"
                host, port = _endpoint_key(base)
                bases.setdefault(base, (host, port))
        if not bases:
            status.update(ran=True, skip_reason="no endpoint answered with a 2xx status")
            return
        targets = sorted(bases)
        if len(targets) > MAX_DEEP_ENDPOINTS:
            status["skip_reason"] = (f"probed the first {MAX_DEEP_ENDPOINTS} of "
                                     f"{len(targets)} endpoints")
            targets = targets[:MAX_DEEP_ENDPOINTS]
        probes = deep.load_probes(DEFAULT_CONFIG_DIR)
        self._emit("probing", f"Deep fingerprint: checking {len(targets)} endpoint(s) "
                   f"for {len(probes)} published file(s)")
        interval = 1.0 / max(1, self.options.rate_limit)
        lock = threading.Lock()
        next_slot = [0.0]
        requests_sent = [0]

        def fetch(url: str):
            with lock:
                wait = next_slot[0] - time.monotonic()
                next_slot[0] = max(time.monotonic(), next_slot[0]) + interval
                requests_sent[0] += 1
            if wait > 0:
                time.sleep(wait)
            if self._cancelled.is_set():
                return None
            return deep.fetch_once(url, timeout=self.options.timeout)

        def one(base: str) -> list[evidence.Component]:
            return deep.probe_components(base, probes, fetch)

        with ThreadPoolExecutor(max_workers=max(1, min(8, self.options.threads))) as pool:
            for base, comps in zip(targets, pool.map(one, targets), strict=False):
                host, port = bases[base]
                for comp in comps:
                    self._add_component(host, port, comp)
                if self._cancelled.is_set():
                    break
        self._check_cancelled()
        status.update(ran=True, inputs=requests_sent[0], outputs=len(self._components))

    def _watch_output(self, csv_file: Path) -> None:
        """Report progress by counting rows written so far."""
        while not self._probe_done.wait(2.0):
            count = _count_rows(csv_file)
            if count != self.progress.endpoints_found:
                self.progress.endpoints_found = count
                self._emit("probing", f"{count} live endpoint(s) so far")

    def _stream(self, argv: list[str]):
        """Run a command, yielding stdout lines. No shell, ever."""
        self._check_cancelled()
        try:
            process = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                # Its own process group, so cancellation reaches the workers.
                start_new_session=True,
            )
        except OSError as exc:
            raise ScanError(f"could not start {argv[0]}: {exc}") from exc

        with self._lock:
            self._processes.add(process)

        stderr_tail: list[str] = []

        def drain_stderr() -> None:
            for line in process.stderr or ():
                text = line.strip()
                if text:
                    stderr_tail.append(text)
                    del stderr_tail[:-20]

        watcher = threading.Thread(target=drain_stderr, daemon=True)
        watcher.start()

        try:
            for line in process.stdout or ():
                if self._cancelled.is_set():
                    break
                yield line
        finally:
            if process.stdout:
                process.stdout.close()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
            watcher.join(timeout=2)
            with self._lock:
                self._processes.discard(process)

        self._check_cancelled()
        if process.returncode not in (0, None):
            detail = "; ".join(stderr_tail[-3:]) or "no error output"
            name = Path(argv[0]).name
            # A negative returncode means the OS terminated the process with
            # a signal it did not choose to exit with itself (our own
            # cancel() is already handled above, via _check_cancelled) — on
            # this codepath that's almost always an OOM kill. Whatever the
            # process had written so far cannot be trusted as "the whole
            # scan, just smaller" the way a normal nonzero exit can.
            if process.returncode < 0:
                sig = -process.returncode
                try:
                    sig_name = signal.Signals(sig).name
                except ValueError:
                    sig_name = str(sig)
                self._last_error = (
                    f"{name} was killed by signal {sig} ({sig_name}) — likely "
                    f"out of memory. This run should not be trusted as complete."
                )
                raise ProcessKilled(self._last_error)
            self._last_error = f"{name} exited {process.returncode}: {detail}"
            raise ScanError(self._last_error)


def _count_rows(csv_file: Path) -> int:
    """Data rows in a partially-written CSV. Cheap, and tolerant of a torn write."""
    try:
        with csv_file.open("rb") as fh:
            return max(0, sum(1 for _ in fh) - 1)
    except (OSError, ValueError):
        return 0


def _https_targets_from_csv(csv_file: Path) -> list[str]:
    """`host:port` for every row httpx actually found live over HTTPS —
    what tlsx should read certificates from, rather than guessing from a
    port number or re-probing hosts httpx already confirmed dead. Column
    names (`host`, `port`, `scheme`) confirmed against real httpx CSV
    output, not guessed from its docs."""
    pairs: set[str] = set()
    try:
        with csv_file.open(encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                if (row.get("scheme") or "").strip().lower() != "https":
                    continue
                host, port = row.get("host"), row.get("port")
                if host and port:
                    pairs.add(f"{host}:{port}")
    except (OSError, csv.Error):
        return []
    return sorted(pairs)


def _json_record(line: str) -> dict | None:
    """One JSON object from a line of dnsx output, or None."""
    try:
        record = json.loads(line)
    except (ValueError, TypeError):
        return None
    return record if isinstance(record, dict) else None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _parse_json_line(line: str) -> dict | None:
    """One JSONL line from dnsx/tlsx, or None for a blank/unparsable line —
    tolerant on purpose, since a single malformed line from a bulk tool run
    should not lose every other line around it."""
    line = line.strip()
    if not line:
        return None
    try:
        return json.loads(line)
    except ValueError:
        return None
