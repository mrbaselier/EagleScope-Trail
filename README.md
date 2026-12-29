# EagleScope

<img src="EagleScope-EASM-Banner.jpeg" alt="EagleScope: Hunt Exposures at Eagle Speed" width="1408" height="704" />

[![CI](https://github.com/mrbaselier/EagleScope-EASM/actions/workflows/ci.yml/badge.svg)](https://github.com/mrbaselier/EagleScope-EASM/actions/workflows/ci.yml)

**EagleScope finds what your internet-facing estate exposes, ranks what needs fixing, and shows
what changed since the last scan.** Point it at domains, IP addresses or address ranges. It runs
from one Docker container, with no cloud account and no per-asset pricing, and your asset list never
leaves your machine.

## Editions

EagleScope comes as **EagleScope Trail** (free: the outside view of your estate, one apex domain) and
**EagleScope Pro** (licensed: scheduled scans, Specific Testing with Nuclei, Security Scan, the EASM
management report and the AI assistant). The manual lists exactly what each one includes.

By using EagleScope you automatically agree to our Terms of Service, Data Processing Agreement and
Security Testing Agreement, all on the website.

## What it does

1. **Finds what is out there.** Subdomains, open ports, web services, TLS certificates, DNS and the
   software each service runs, correlated into one list of endpoints.
2. **Says what needs fixing.** Every issue is ranked by how much it matters, in plain English, with
   the evidence and a fix. Each finding is labelled `confirmed`, `probable` or `possible`, so a version
   banner never passes for proof.
3. **Shows what changed.** New, gone and modified assets since any earlier scan, and the names found
   in certificates that you have not scanned yet.

It also runs authorised Nuclei checks on the endpoints you choose, re-checks single endpoints without
a full scan, watches products you name, and sends alerts to Slack, Teams, Discord, Signal or a webhook.
It alerts on a name that no earlier scan has seen, shows each name's source, and lets you triage the
start-page screenshots in one grid. Hosts go in and out as plain lists, and a manual brute force
(with your own wordlist) is available when you choose it.

## Who it is for

- **Penetration testers:** the attack surface of a client, in one pass, with a workbook for the report.
- **Security operations:** recurring scans, and a *What changed* view of what appeared overnight.
- **AppSec and vulnerability management:** the inventory you need before a scanner can help, with
  software, versions, end-of-life products and CISA's list of exploited products.

## Requirements

EagleScope runs in one Linux container, so the host only needs Docker. The application is the same on every
system. It does not run natively on Windows or macOS: on those, Docker Desktop runs the Linux container for you.

| System | Status | What you need |
|---|---|---|
| **Linux**, x86_64 | Tested | Docker Engine and Docker Compose v2. Tested on Ubuntu 24.04 LTS and Kali Linux. |
| **Windows 10 (22H2) or Windows 11**, 64-bit | Supported, not yet tested | Docker Desktop with the WSL 2 backend, and virtualisation turned on in the BIOS or UEFI. |
| **macOS 13 or later**, Intel | Supported, not yet tested | Docker Desktop. |
| **macOS**, Apple silicon | Not yet built or tested | The image is built for x86_64 only at present. |

**Hardware.** Two CPU cores and 4 GB of RAM given to Docker (8 GB recommended on the host). The container
itself is capped at 2 GB. Keep at least **5 GB free** on the Docker host for the first build: the image is about
1.9 GB and the build needs temporary space. The data volume starts at about 30 MB and grows with each scan.

**Network.** Outbound internet for scans, DNS and the licence check. By default the web interface listens only on
this machine (`127.0.0.1:8099`).

**Windows notes.**
- Docker Desktop needs WSL 2. Limit or raise its memory in `%UserProfile%\.wslconfig` (for example
  `memory=4GB`). A small WSL virtual machine can stop a scan with no clear error.
- Run the commands below in PowerShell or Windows Terminal. The `docker compose` commands are the same.
- The repository's `.gitattributes` keeps text files with Linux line endings, so the Dockerfile and scripts work
  after a Windows checkout. Do not turn on `core.autocrlf` for this repository.

## Quick start

You need Docker and Docker Compose (see *Requirements*).

**Disk space.** The image is about **1.9 GB** once built. The build also downloads base layers and needs
temporary space, so keep at least **5 GB free** on the Docker host for the first build (an estimate). After
that, the data volume starts at about 30 MB and grows with each scan: the database, the raw results and the
reports. Plan for more space as scanning grows, and back up the volume before upgrades.

```bash
git clone https://github.com/mrbaselier/EagleScope-EASM
cd EagleScope-EASM
docker compose up --build
```

Watch the log for the setup key:

```
EagleScope setup key (save this; it creates the first admin account, then stops working for sign-in): ...
```

Copy it. It is printed when the container first starts, and the same key is kept in the data volume. The
log is replaced on each rebuild, so if you need it later, run `docker compose exec eaglescope cat /data/auth.key`. Open **http://127.0.0.1:8099**, paste
the key, create the first admin account and set up an authenticator app. After that, everyone signs in
with their own account.

Your data lives in a Docker volume and survives restarts. The `config/` folder is mounted from your
checkout, so tuning survives a rebuild. If no admin can sign in, see *Recovering admin access* in the
manual.

To let customers on your LAN open signing links, set `EAGLESCOPE_BIND` in `.env` to your LAN address,
and give that address under **Settings**. The manual explains both (*Create a Signing Link on your LAN*).

## A short tour

**Create a project, then scan.** A project is one target: a client, your company, a business unit.
Paste domains, IP addresses and CIDR ranges, mixed freely. You can also import a `.txt`, `.csv` or
`.xlsx` list. Choose how much to ask of the targets (*Standard*, *Thorough* or *Deep*) and which ports
to check. Tick the authorisation box, then start the scan or schedule it. Scans also look for names you
did not type: neighbouring addresses in known ranges, and hostnames that certificates reveal.

**Read the results.**

| Section | What it is for |
|---|---|
| **Overview** | The headline: what needs attention and why. The **EASM** section's **Asset Overview** lists every asset, worst risk first, with filters, the query bar and the AI search bar. **Software** shows the products and versions found, and where. |
| **Findings** | **All issues**: every finding, ranked, with the evidence and a fix. Start here. **Screenshots** shows the start pages, riskiest first. **Since last scan** and **Newly discovered** show what changed. |
| **Scanning** | **Scans & projects** to start and manage scans, **Schedules** for recurring ones, **What was collected** for what a scan could not see, and **How scoring works**, where admins can change the points and caps. |
| **Overview** | The headline, **Agreements** (shown while agreements are required) and **Docs**: the manual, the upgrade manual, Data Security and the changelog. |
| **EASM** | Asset Overview, Software and **EASM Reports**: the external attack surface, and a management report you can print or save as PDF. |
| **Specific Testing (Nuclei)** | **Run checks**, **History** and **Templates**. See *Verify* below. |
| **Settings** (top bar) | Your account and MFA, API tokens, users and roles, the audit log, the public address for signing links, the text customers read when they sign, and AI. |

The sidebar lists every page, in the groups described in the manual.

Search with the query bar: `env:prod`, `status:200`, `risk_score>60`, `product:PHP>=7.4`,
`product:!WordPress`. The **Legend** button lists every form with examples you can click.

Click any row to open its drawer: the overview, why it has its score, DNS and edge, the technology it
runs, its history, related hosts and the raw record.

**Export** to CSV or Excel from any view. The export follows the filter you are looking at. For
another tool, **Host list (.txt)** gives one host per line.

## Free trial and licence

Without a licence EagleScope runs as a free trial: one apex domain and basic scans. Verify checks,
QuickScan and scheduled scans need a licence. An admin enters the licence key under Settings →
Licence and presses Activate. The manual (section 7c) explains the details.

## Disabled domains

Some names you do not want scanned, probed or checked again: a partner's host, a domain you have
handed over, a name that keeps coming back. Disable it, and nothing is sent to it again: no scan,
scheduled scan, re-check or Nuclei run. A disabled domain also covers its subdomains.

Disable from **What changed** (Newly discovered), from an endpoint's drawer, from the results grid
(tick rows, then **Disable domains**), or from **Scans & projects → Disabled domains**, where you can
also enable several at once. Every change has an **Undo**. Results found before stay in the history.

## Verify: authorised Nuclei checks

Verify runs [Nuclei](https://github.com/projectdiscovery/nuclei) templates against endpoints you
choose. By default, a project needs a signed agreement first: the customer, the scope, the dates, the
tests and the re-check techniques it covers. The customer signs through a password-protected link,
with no account, and the page shows the agreement and the choice of tests. An agreement can allow
**all current and future tests** instead of a list.

A project can have several valid agreements. An admin chooses which one it runs under with **Run under
this one**, and **Use automatic choice** goes back to the newest valid one. The text customers read
above the choice is set under **Settings → Signing page text**: one text for all-tests links and one for
specific tests, with defaults. An admin can switch the agreement requirement off under **Settings** for
installations where no agreement is needed. Each change is written to the audit log.

## Brute force, when you choose it

Brute force guesses names from a wordlist you supply, one DNS query per guess, under the domains you
typed. It is off by default and never part of a preset or a schedule. Tick it in the scan form, pick or
upload a wordlist, and set the rate; the preflight shows the extra DNS traffic before you start. Only
the domains you typed are guessed, and each found name is marked as found by brute force. The manual
has the rules in full.

## Three more sources, each opt-in

- **Wayback Machine, old URLs.** Reads the URLs the Internet Archive stored under your domains. The archive
  receives the domains, so the preflight says so. Only names that still resolve are probed.
- **Cloud services from DNS records.** Reads the TXT and MX records of your domains and reports the cloud
  services they name, such as Microsoft 365 or Google Workspace. DNS only, and no hosts are added.
- **Email records: SPF, DKIM and DMARC.** Reads each typed domain's sender policy, DMARC policy and common DKIM
  keys, and reports what is missing or weak. DNS only, against the domains' own name servers. Shown on the domain
  rows of Asset Overview. Part of All-in.
- **Names built from known ones.** Tries names such as `dev-api` and `api-old` under your domains, at a fixed
  rate, as DNS queries to the domains' own name servers. Active, like brute force.

None of them is part of a preset or a schedule. The manual, section 4, has the details.

## Command line

The `eaglescope` command is installed inside the container, not on your computer. Run each command
through the container, from the folder that holds `docker-compose.yml`:

```bash
docker compose exec eaglescope eaglescope <command>
```

For example:

```bash
docker compose exec eaglescope eaglescope scan acme.com                  # a live scan
cat hosts.txt | docker compose exec -i eaglescope eaglescope scan - --project acme --authorised  # targets from standard input
docker compose exec eaglescope eaglescope query --project acme --format hosts   # hosts out, one per line
docker compose exec eaglescope eaglescope report                         # the report in the terminal
docker compose exec eaglescope eaglescope doctor                         # check the scanners and the configuration
docker compose exec eaglescope eaglescope kev sync                       # load CISA's list of exploited products
docker compose exec eaglescope eaglescope user --help                    # accounts, roles, MFA and recovery
```

To import a file such as an httpx CSV, copy it into the container first, because the container cannot read
your files directly:

```bash
docker compose cp scan.csv eaglescope:/tmp/scan.csv
docker compose exec eaglescope eaglescope ingest /tmp/scan.csv --project acme
```

Use `-i` with `exec` when a command reads standard input, as in the piped scan above. Without it, the
input is not passed in.

A command-line scan given `--project` obeys that project's disabled domains. Without `--project`, nothing is disabled.

## API

Most of what the screens do is also in the API. Create a token under **Settings**, choosing what it may do: full access,
read only, scanning, or Verify. Tokens expire after 90 days unless you choose otherwise. The manual's
API section lists every route.

## Documentation

- **[The manual](manual.md)**: how to run, use, configure and extend EagleScope.
- **[Changes](changes.md)**: what changed, when, and any step needed after pulling.

## Development

```bash
pip install -e '.[dev]'
pytest                       # the test suite
ruff check eaglescope tests  # lint
```

The browser tests (`tests/test_ui_parser.py`, `tests/test_ui_smoke.py`) need Playwright and Chromium,
and are described in the manual. The CI workflow runs the tests, validates the configuration, checks
that an offline export references nothing external, and runs the browser tests with a no-skip check.

## Origin and licence

EagleScope is source-available under the [EagleScope License](LICENSE): you may use it, but not modify,
redistribute or reverse engineer it. It is not open source. EagleScope is built on
[FrogScope](https://github.com/iamthefrogy/frogscope), an earlier MIT-licensed project by frogy. Those parts keep
their MIT licence, and the notice is in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The design,
the scanning pipeline, the correlation of hosts, addresses and certificates, and most of the scoring come
from that project. EagleScope builds these additions on top.

### What EagleScope adds

- **Accounts instead of one shared key.** Named users with roles, passwords and authenticator-app MFA,
  recovery codes, sessions, API tokens with scopes and an expiry, and an audit log of every change.
- **Signed agreements and Verify.** Nuclei checks run only under a signed agreement. Customers sign
  through a password-protected link, admins sign with MFA, and agreements can be amended, revoked or
  chosen per project. Templates are reviewed, pinned by hash and gated before they can run.
- **Re-checks of single endpoints.** DNS, fingerprint, TLS, Shodan, deep-probe and screenshot checks on
  chosen endpoints, without a full scan. They run as background jobs and never change the baseline.
- **Screenshots, opt-in.** Start pages are captured when you allow it, and a gallery sorts them by risk.
- **Brute force, when you choose it.** Guesses names from your own wordlist, off by default and never part
  of a preset or a schedule.
- **Discovery Graph.** An interactive map of hosts, addresses, CNAME links, reverse DNS and shared
  certificates. Drag the nodes, and turn on labels for all of them. The earlier version showed the same
  relations as a sortable table.
- **Custom port lists and scan levels.** Choose named port sets or your own list of up to 500 ports, and
  Standard, Thorough or Deep checks.
- **Disabled domains.** Names you do not want touched are left alone by scans, schedules, re-checks and
  Verify, with Undo.
- **Alerts per project in the browser.** Slack, Microsoft Teams, Discord, Signal and webhook targets, plus
  product watches that alert when a named product appears.
- **Sidebar layout, and search.** A page search, a query bar with a legend, an AI-powered search bar, and
  AI explanations with the provider of your choice, including a local server.
- **Validate finding (AI, optional).** A drawer tab that explains a host's score in plain words, with the read-only
  commands to check it yourself. It appears only while the AI assistant is on, and it is asked only on request.
  You can paste a command's output and have the AI record a verdict (confirmed, not reproduced, inconclusive).
  The output is redacted and previewed first, and it is not stored.
- **Editable scoring.** Admins change the points of each rule and the caps of each bucket in the browser.
  The change is saved in the data folder and applies to new scans. `eaglescope rescore` updates the stored
  scores.

Everything else is inherited from that earlier work and still works the same way: passive discovery, the
fingerprints and the rules, which are editable data, offline analysis, and exports.

## Use it responsibly

EagleScope asks you to confirm that you are authorised to scan each target, and it records that you did.
It cannot verify the authorisation. Scan only what you own or have written permission to test.
