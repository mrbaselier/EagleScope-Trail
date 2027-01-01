# EagleScope manual

How EagleScope works, from the point of view of the person using it and the
person changing it. For installing and a quick tour, see [README.md](README.md).
The maintainer procedure for detection data is kept outside this manual.
For what changed and when, see [changes.md](changes.md).

EagleScope is built on earlier open-source work. See the README and LICENSE for credits.

---

## 1. What it does

### Editions: Trail and Pro

EagleScope comes in two editions.

- **EagleScope Trail** is free. It covers the outside view of your estate:
  Overview, Asset Overview, Software, All issues, Since last scan, Newly
  discovered, Scans and projects (one apex domain, no IP ranges), What was
  collected, How scoring works, Devices, Docs, Settings (the licence card and
  backup export and import) and My account.
- **EagleScope Pro** adds the rest: scheduled scans, Specific Testing (Nuclei)
  with agreements, Security Scan (QuickScan)
  with its reports, the EASM management report, and the AI assistant. Pro is
  unlocked by a licence, see section 7c.

The Trail shows the Pro items greyed out, each with a Pro label. A banner at the
top of every page says what EagleScope Pro adds, and it cannot be dismissed.
Settings says "Trail version: use EagleScope Pro for full features."

EagleScope takes the things you own on the internet (domains, IP addresses,
CIDR ranges) and tells you:

1. **What is out there** — every reachable host, port, certificate and DNS
   record, correlated together.
2. **What needs fixing**, ranked by how much it matters, with each finding
   labelled `confirmed`, `probable` or `possible`.
3. **What changed** since the previous scan of the same project.

Everything runs in one Docker container. Scanning is the only step that sends
network traffic. Analysis, scoring, diffing and the UI all work offline, on
data already stored in a local SQLite database.

---

## 2. Running it

The host needs Docker and Docker Compose. Linux is tested. Windows (Docker Desktop with the WSL 2
backend) and macOS (Docker Desktop) are supported but not yet tested. The README's *Requirements* section lists
the hardware, the disk space and the Windows notes.

```bash
docker compose up --build
```

- The app listens on `http://127.0.0.1:8099` only.
- On the first start the container prints a **setup key** in its log, and saves it in the data volume
  as `/data/auth.key`. It is used once, on the setup screen, to create the first admin account.
  The log is replaced each time the container is rebuilt, so read the key from the data volume:
  `docker compose exec eaglescope cat /data/auth.key`. Once the first admin exists, the key is no
  longer needed for sign-in. Do not paste it into chats or tickets.
- After that, everyone signs in with their own account: a password and a
  six-digit code from an authenticator app. See **Accounts and sign-in** below.
- Set a fixed setup key with `EAGLESCOPE_AUTH_KEY` in `docker-compose.yml` if you
  want one that survives a volume reset. It has no use after the first admin exists.
### Accounts and sign-in

- **Who can sign in.** Named accounts only. There is no shared password. Every
  account needs a password and an authenticator code, and MFA is required for
  every role.
- **Roles.** `admin` manages users and reads the audit log. `operator` starts scans,
  re-checks and uploads. `viewer` reads results and can change nothing.
- **First sign-in.** An admin sets an initial password for a new user. At first
  sign-in the user chooses their own password, then adds the setup key to an
  authenticator app (Aegis, Google Authenticator, 1Password and similar). They save
  the eight recovery codes shown once, and enter a code to finish.
- **Lockout.** Five wrong passwords or codes lock the account for 15 minutes. A sign-in
  attempt during the lock, with the right password or not, is refused with the same message as any
  other failure: *the username, password or code is not right*. That message never says which part
  was wrong or whether the account exists. The audit log records the real reason for admins. An
  admin can also unlock the account from the command line (below). A single address that makes 30
  failed sign-ins within 15 minutes is refused with `429` for the rest of that window. The count is
  kept in memory and resets when the container restarts.
- **Sessions.** A session ends after 30 minutes idle, or 12 hours after sign-in.
  Changing your password signs out your other sessions.
- **API tokens.** Create one in Settings → API tokens. It acts as you, with your
  role, lasts up to 365 days, and is shown once. Revoke it there at any time.
  A token cannot create other tokens.
- **Audit log.** Settings → Audit log (admins) shows sign-ins, failures,
  password and user changes, token changes, and access refused by role.

### Recovering admin access

If nobody can sign in as an admin, recover from the server itself. These commands
do not use the web and do not need the setup key. Run them where the container runs:

```bash
docker compose exec eaglescope eaglescope user list
```

`list` shows every account, its role, and what is pending: `MFA not set up`,
`password to change`, `locked`, or `disabled`. Start there.

| Situation | Command |
| --- | --- |
| Forgot the password | `eaglescope user reset-password NAME` |
| Lost the authenticator app (phone replaced or wiped) | `eaglescope user reset-mfa NAME` |
| Locked out by too many wrong sign-ins | `eaglescope user unlock NAME` |
| Account was disabled | `eaglescope user enable NAME` |
| The only admin is lost, or no admin can sign in | `eaglescope user create-admin NAME` |
| An existing account must become admin again | `eaglescope user role NAME admin` |

Each one is run as `docker compose exec eaglescope eaglescope user COMMAND NAME`.

What happens next, for each case:

- **Password reset.** The command asks for the new password twice, without echoing it.
  The person signs in with it, sets their own password, and every session they had ends.
- **MFA reset.** The person signs in with their password and then sets up a new
  authenticator. Their old recovery codes stop working too, so they must save the new
  eight codes when they enrol.
- **Unlock.** The lock ends at once. The person signs in as usual.
- **Create admin.** The command asks for a password of at least 12 characters. Sign in
  with that name and password, then set up an authenticator. The name must be new: a
  second run with the same name is refused, so an existing account cannot be changed
  this way. To take over an existing account, use `role NAME admin`.
- **Role.** Changes the account's role; the person's sign-in and MFA stay as they were.

The command refuses to disable or demote the last active admin, so a mistake cannot
leave the installation with nobody able to manage it. Make a second admin first, then
change the first.

Every recovery change is written to the audit log with source `cli`. Look there
after recovering, to confirm what was done.

Commands that set a password ask for it twice, without echoing it. Each change is
recorded in the audit log with source `cli`. The setup key is not needed for these.

**Upgrading from the shared key.** The old key no longer opens the API. Anything
that sent `X-Auth-Key` needs an API token from a named user. Once the first admin
exists, the setup screen is closed, and the key does nothing else.

- Data lives in the `eaglescope-data` volume (database, key file, archived
  scan files). `./config` is mounted from the checkout, so tuning survives a
  rebuild.
- Stop and start freely with `docker compose down` / `docker compose up`.
  Use `--build` after any code change; a plain `up` reuses the old image.

### Running without Docker (development)

```bash
pip install -e ".[dev]"
eaglescope init            # creates the data directory and database
eaglescope serve           # http://127.0.0.1:8099
python3 -m pytest          # the test suite
```

The scanner binaries (subfinder, httpx, naabu, dnsx, mapcidr, tlsx) are only
needed to run real scans. Tests that need them are skipped when they are
missing. The Docker image bundles them.

---

## 3. The screens

The sidebar has these groups: **Overview**, **EASM**, **Findings**, **Scanning**, **Security Scan**
and **Specific Testing (Nuclei)**. **Settings** is in the top bar. Clicking **EagleScope** in the top bar
returns to the Overview. On a narrow window the sidebar becomes one scrolling row above the page.

A section can also be opened by typing its address. `#fix` opens What to fix, `#data`
Configuration, `#changed` What changed, `#verify` Verify, `#schedules` Schedules and
`#summary` Summary, each on its first sub-tab. The address then shows the sub-tab
(for example `#findings`), so a bookmark keeps you where you were.

| Page | What it is for |
|---|---|
| **Overview** | The headline: what needs attention and why, with the scan quality and the highest-risk hosts. |
| **Asset Overview** (EASM section) | The scored asset table: **All assets**, Network, Application, Certificates, On-prem, Cloud, **Discovery Graph** (the map), and Devices. Click a row for its detail drawer. |
| **Software** (EASM section) | Products and versions found, grouped by product, and where each one runs. |
| **EASM Reports** (EASM section) | The external attack surface as one management report with the EagleScope logo: status, risk, exposure, devices, the riskiest hosts, end-of-life software and change since the last scan. Open it and print or save it as PDF, or download the HTML. |
| **All issues** | Every finding, ranked by severity, with evidence and a fix. Start here day to day. **Screenshots** is the visual triage view: the start-page screenshots, riskiest first (section 3, Screenshots). |
| **Since last scan** and **Newly discovered** | New, gone and modified assets since the previous scan, and names found in certificates or neighbouring addresses that no earlier scan had seen. Newly discovered shows, for each name, the date and the scan it was first found in. |
| **Scans & projects** | Start a scan, upload an httpx CSV, manage projects, disabled domains, notifications, and the danger zone (delete a project's data or everything). |
| **Schedules** | Every recurring scan across projects. |
| **What was collected** | What each scan could and could not see. |
| **How scoring works** | How each score is built, rule by rule. Admins can change the points of a rule and the caps of a bucket; see section 9. |
| **Agreements** (Overview section) | Signed scope that a check or a scan needs, and the signing links that customers use. Shown while agreements are required. |
| **Docs** (Overview section) | This manual, the upgrade manual and the changelog, read in the browser. |
| **Security Scan Reports** | QuickScan reports: view, download or remove. |
| **Specific Testing (Nuclei)** | Run checks, History and Templates: Nuclei checks on chosen endpoints, under a signed agreement (or with agreements switched off in Settings). See section 12b. |
| **Settings** (top bar) | Installation-wide: your password and MFA, API tokens, users and roles, the audit log (admins), the public address for signing links, the signing page text, and AI. Not tied to a project. |

A project is one target (a client, a business unit). Diffs and trends never
cross projects. The project selector is in the top bar.

### When a part of a page cannot be shown

If one panel fails to draw, the page shows a message in its place, with **Try again**
and, in the endpoint drawer, **Close**. The rest of EagleScope keeps working: the rail,
the sub-tabs, and the other tabs of the drawer. If the message keeps coming back, reload
the page and tell whoever runs EagleScope what the message says.

### Disabled domains in the grid

A row on a disabled domain (or a subdomain of one) is dimmed and marked **disabled** in
its first column. The Asset Overview's selection toolbar, shown when you tick rows, has
**Disable domains** and **Enable domains**. They act on the domains of the rows you ticked,
and the notice says what changed and offers **Undo**. Section 4 describes what a disabled
domain stops.

### Screenshots, for triage

**What to fix → Screenshots** shows the start-page screenshots of a scan as a grid of cards,
riskiest first. Each card has the picture, then the host and port, the page title, the
status code and the risk band with its score. Click a card to open the same drawer as a
grid row. The filter box narrows the grid by host or page title, and **Load more** shows
the next sixty.

Screenshots exist only when the scan took them: a **Deep** scan, with Chromium on the
scanner (section 4). The tab says how many endpoints have one. Without screenshots the
tab says so and explains why.

### Host lists, in and out

Export a list of hosts, one name per line and each once, for another tool. In the grid's
**Export** menu, **Host list (.txt), this filter** downloads the hosts that match the
current filter. The command line does the same with `eaglescope query --format hosts`
(section 11). Going the other way, a scan reads its targets from standard input with
`eaglescope scan -`, one or more per line, `#` starting a comment (section 11).

### Search bars on the asset table

The asset table has two bars, each with a name. The **Query Bar** takes filters and
words (`env:prod`, `product:apache`), then Enter. The **AI-Powered Search Bar** takes
a sentence in plain words and applies it as filters; you can undo that with **Undo the
question**. AI actions carry the sparkle mark.

### Dark mode

The ☾ / ☀ button (top right, and on the access-key screen) switches theme. If
you have never chosen one, EagleScope follows your operating system's light or
dark setting. Your choice is stored in the browser.

### The layout

EagleScope has one layout. Pages are grouped in a sidebar: Overview (the **Overview**
page, **Agreements** and **Docs**), Scanning, EASM (**Asset Overview**, **Software** and **EASM Reports**),
Findings, Security Scan (QuickScan, the AdvancedScan information page and **Security Scan Reports**), and
**Specific Testing (Nuclei)**. Each page has a short description. The layout works in
light and dark mode. In a narrow window the sidebar becomes a strip that scrolls
sideways.

Settings has a **← Back** button in both layouts, and returns you to the page you
came from.

In the new layout, **⌘K** (or Ctrl+K) opens **Go to a page**: type a few words
of a page's name or its group, and press Enter.

---

## 4. Running a scan

Open **Scanning → Scans & projects**, or use the
scan box in the first-run screen.

1. Choose or create a project.
2. Enter targets: domains, IP addresses or CIDR ranges, one per line or
   comma-separated, mixed freely.
3. Choose the **ports to check**:
   - **Standard web** — 80, 443.
   - **Common web and proxy ports** — the default for recurring scans.
   - **Wide** — adds app servers and management ports. Slower and more visible.
   - **Devices** — wide, plus SSH, Telnet, FTP, SMB, RDP, VNC, database, PPTP and
     appliance management ports. This is what finds network devices and remote-access
     services. TCP only: UDP services (SNMP, IPsec, OpenVPN) are not probed yet.
   - **Custom port list…** — type ports and ranges, for example
     `80, 443, 8000-8100`. Up to 500 ports; each must be 1–65535. A live hint
     shows the count and flags anything it can't read. This is a fixed list you
     choose. The scan does not search for services on other ports.
4. Choose a **scan level**. It sets the three extra checks below the port
   choice, so you can see what the targets will receive:

   | Level | What it adds | What the targets receive | Third parties |
   |---|---|---|---|
   | **Standard** | Nothing | One ordinary web request and one TLS handshake per endpoint | None |
   | **Thorough** | Shodan InternetDB lookup | The same as Standard | Your addresses go to Shodan |
   | **Deep** | Version-file fingerprint and a page screenshot | A few GET requests per live endpoint, and one headless browser visit each | Shodan, and the pages' own scripts |
   | **All-in** | Everything in Deep, plus the four discovery sources in step 3a (Wayback Machine, cloud services from DNS records, email records, names built from known ones) | Deep, plus up to 2,000 DNS queries per domain for built names | Shodan, the Internet Archive, and the pages' own scripts. Brute force is never included |

   Standard is not passive: the web request and the TLS handshake are active,
   and every scan makes them. The preflight summary lists each step. The checkboxes under the levels show the same
   settings. A set of checkboxes that matches no level is shown as **Custom**.
   Standard, Thorough and Deep leave the three discovery sources in step 3a of the pipeline
   (Wayback Machine, cloud services from DNS records, email records, names built from known ones) off. All-in
   turns them on. Brute force is never part of a level.
5. Leave **Find subdomains first** ticked to enumerate passive sources, or
   untick it to probe only what you typed.
6. Tick the authorisation box.
   **Before you start** appears above the buttons and updates as you type. It is
   computed on the server from the same rules the scan uses, with no network
   traffic. It shows how many hosts are known, the addresses, the ports, a floor
   on the number of probes and roughly how long they take at the rate limit. Each
   step is marked **contacts targets** or **no target contact**, and any third
   party that sees your addresses or names is named. Warnings appear here too:
   a missing authorisation, active checks, a large range, and a list above
   500 hosts, where the scan pauses for your approval after discovery. It records that you are allowed to test these
   targets. It cannot verify it.
7. **Start scan**, or **Schedule scan** to repeat it.

For IP and CIDR targets the scan resolves reverse DNS first, so each address
gets a name where one exists.

### Brute force (manual, optional)

Brute force guesses names: each word of a wordlist is tried under each domain you typed,
as one DNS query to that domain's name servers. It is the one thing EagleScope does that
a passive scan does not, and it sends a lot of queries to someone's DNS, so it is off
unless you turn it on for one scan. It is never part of a preset, a schedule, or the
default.

To use it, tick **Brute-force names under my domains (MANUAL, ACTIVE, opt-in)** in the
scan form. Then:

- **Choose a wordlist.** Pick one already stored, or upload a `.txt` file, one name per
  line, with `#` for comments. Upload needs an operator or admin account. A wordlist
  is cleaned on upload: names are lower-cased, duplicates removed, and lines that are not
  DNS names are skipped and counted. A wordlist with no usable names, a file over 2 MB,
  or more than 50,000 usable names is refused with the reason. Split it, or keep the
  likeliest names.
- **Set the rate.** Queries per second, 1 to 500, default 50. The rate is a hard limit.
  At 50 a second, a 10,000-name list takes about three minutes per domain.
- **Read the preflight.** The plan lists **Brute force names (manual)** with the rate
  and says that the domain's own name servers receive each guessed name.

What it does not do. It guesses only under the domains you typed, never under an address,
never under a name that a passive source found. Names that are not under the domain are
dropped. Wildcard zones, where every name answers, are handled by EagleScope: it resolves three random labels first, and drops any guess whose addresses are only the wildcard's. dnsx itself does not filter these in brute mode (tested). Found names are
probed like any other, and each is marked **wordlist brute force** in **Found by**. A
disabled domain stays disabled: a guessed name under it gets no traffic.

On the command line: `eaglescope scan example.com --project NAME --authorised --brute-force words.txt --brute-rate 50`.
The file is read on the machine that runs the scan. The web app uses the stored wordlists instead, so
a browser never supplies a path.

If dnsx is not installed on the scanner, the step says so and guesses nothing.

### What the progress panel shows

While a scan runs, **What the scan is sending** shows, for each tool:

- **Port scan (naabu):** the number of ports it checks and the list itself,
  the number of hosts, the open ports found so far (for example
  `443 (12), 8443 (2)`), and its command line.
- **Web probe (httpx):** how many hosts or host:port pairs it probes, which
  ports, and whether it probes every host or only the pairs naabu found open.

File paths in the command display are shortened, and long port lists are
summarised. The commands that actually run are not changed by the display.

If enumeration finds more hosts than the threshold, the scan pauses at
"awaiting approval" and shows a sample. Nothing is probed until you approve.

---

## 5. What a scan does, step by step

The pipeline lives in `eaglescope/scan/runner.py` and `eaglescope/scan/options.py`.

1. **Preflight** — checks DNS and outbound network access, unless
   `EAGLESCOPE_SKIP_PREFLIGHT` is set.
2. **Enumerate** — passive subdomain discovery with subfinder, if enabled.
   Brute force runs only when you choose it with a wordlist (section 4, Brute force).
3. **Resolve targets** — IP and CIDR targets are expanded and reverse-resolved
   (dnsx, mapcidr).
3a. **Passive discovery** (`eaglescope/scan/discovery.py`, run from
   `_discover_more` in `runner.py`). Two optional methods find names the scan
   was not given. Anything they find is probed in this same scan, and it is
   merged into the one target list, so a name found twice is probed once.
   - **Neighbour reverse DNS** (on by default). For each /24 that holds a known
     address, every other address in that block gets a reverse-DNS (PTR)
     query. DNS queries only: nothing is sent to the neighbours. The busiest
     blocks come first, capped at 4096 queries per scan. A neighbour is
     **never probed**. Its name is probed only when it sits under one of the
     scan's own domains; any other name is shown on the IP row and never
     treated as yours.
   - **Shodan InternetDB** (**PASSIVE, opt-in**; off by default). Asks
     `internetdb.shodan.io` what Shodan has recorded for your own addresses:
     open ports, hostnames and known CVEs. Those addresses leave your machine,
     so the scan page warns before you enable it. Only your addresses are
     looked up, never neighbours, capped at 500 per scan. In-scope hostnames
     it returns are probed. The ports are shown, not scanned. Nothing is sent
     to the targets.
   - **Wayback Machine, old URLs** (**PASSIVE for the target, opt-in**; off by
     default). Asks the Internet Archive for the URLs it stored under each domain
     you typed. The archive receives those domains. Only names under your domains
     are kept, and only the names that still have DNS (an address or a CNAME) are
     probed, so nothing dead is scanned. Up to 20,000 archived URLs are read per
     domain. The target receives no request.
   - **Cloud services from DNS records** (**DNS only, opt-in**; off by default).
     Reads the TXT and MX records of your domains and reports the cloud services
     they name, such as Microsoft 365, Google Workspace or Mailchimp. A record shows
     that a service was set up for the domain, not that it is still in use. The
     result is kept with the scan and adds no hosts.
   - **Email records: SPF, DKIM and DMARC** (**DNS only, opt-in**; off by default; part of **All-in**).
     Reads each typed domain's sender policy (SPF), its DMARC policy, and its DKIM key. DKIM is looked up under
     23 common selectors (`google`, `selector1`, `default`, and others), so a key under a private selector is not
     seen; that absence is reported as *not seen*, not as a fault. The lookups go to the domain's own name servers.
     No mail server is contacted. The result is a summary per domain, shown on its row in **Asset Overview** when
     **Group by domain** is on, and it does not change any score. Findings: no SPF or DMARC record, an SPF that accepts
     any sender (`+all`), an SPF over 10 lookups, a DMARC that only monitors (`p=none`), a DMARC that covers only
     part of the mail (`pct`), and a DMARC policy that is not valid. A soft SPF (`~all`) is noted as
     information only.
   - **Names built from known ones** (**ACTIVE, opt-in**; off by default). Builds
     names from the labels already known under each domain (`dev-api`, `api-old`)
     and tries them as DNS queries to the domain's own name servers, at 25 a
     second, up to 2,000 names per domain. Wildcard zones are filtered out, and
     only names under your domains are kept. Names found are probed like any other.
4. **Approval gate** — if the host count is above the threshold, stop and wait
   for approval.
5. **Port scan** — naabu, TCP connect scan, on exactly the ports of the chosen
   profile or custom list.
6. **Probe** — httpx on the open host:port pairs naabu found (or on every host,
   if naabu could not run) with the profile's ports. Collects status, title,
   server, technology, TLS, favicon hash, JARM, ASN and redirects. It also
   keeps each endpoint's raw response (`-sr`), which step 6a reads. This is
   the same single request per endpoint a browser makes.
6a. **Evidence (passive)** — `_collect_evidence` in `runner.py`, using
   `scan/evidence.py` and `config/components.yaml`. It reads the stored
   responses (headers, Set-Cookie names, the start of the HTML) and records
   what they name. No request is sent. The raw responses are deleted once read.
6b. **Deep fingerprint (ACTIVE, opt-in)** — `scan/deep.py` and
   `config/deep_probes.yaml`. For each endpoint that answered 2xx it sends a
   few GET requests for published files (`package.json`, `composer.json`, the
   WordPress `readme.html`, Drupal's and Joomla's version files). For products
   CISA lists as exploited, it also reads the version each one serves on purpose:
   Grafana's `/api/health`, Jenkins's `/login` page, and Tomcat's root page. Each
   request is rate-limited to the scan's rate limit, redirects are not followed,
   and at most 500 endpoints are visited.
   Jenkins also sends its version in an `X-Jenkins` header on every response, so
   it is read passively, with no deep fingerprint needed.
6c. **Screenshots (ACTIVE, opt-in)** — httpx drives a headless Chromium to load
   each start page and saves a viewport image. It runs the page's JavaScript
   and loads its resources, so it is a full browser visit. Without Chromium on
   the scanner, the scan skips it and says so.
7. **Correlate** — DNS records, reverse DNS, CIDR membership and TLS
   certificates (dnsx, tlsx), when those tools are present.
8. **Output** — one CSV of endpoints, handed to ingest.

Each external call runs as a list of arguments, never through a shell. Each
call retries with back-off. A call that fails after its retries is recorded in
the run's failures list and shown in the UI.

---

### What we learn about each endpoint

| Data | Where it comes from | Passive or active |
|---|---|---|
| Web server and version (`Server`) | The response httpx already fetched | Active, one GET, no extra request |
| Technologies and versions (httpx `tech`, e.g. PHP 7.4.3, WordPress 5.8) | httpx's own detection on that response | As above |
| Language and framework from headers (`X-Powered-By`, `X-AspNet-Version`, `X-Generator`) | Stored response (6a) | Passive: read, no request |
| Session cookies that name a stack (`PHPSESSID`, `ASP.NET_SessionId`, `JSESSIONID`) | Stored response (6a) | Passive |
| CMS from the generator tag and library names from script files | Stored response (6a) | Passive |
| Software bill: every product once, with its sources | Ingest merges 6a and httpx `tech` (`ingest/components.py`) | Passive |
| Favicon hash and MD5 | httpx `-favicon`, one GET to `/favicon.ico` | Active, one extra GET |
| JARM (TLS fingerprint) | httpx `-jarm`, about ten TLS handshakes | Active |
| Certificate, DNS, reverse DNS | dnsx and tlsx | DNS: passive. TLS: active, one handshake |
| Published dependency manifests and CMS version files | Deep fingerprint (6b) | Active, opt-in |
| Start-page screenshot | Screenshot step (6c) | Active, opt-in |
| Neighbouring names | Neighbour reverse DNS (step 3a) | Passive |
| Shodan's view of your addresses | InternetDB (step 3a) | Passive for the target. Your addresses go to Shodan |
| Old URLs under your domains | Wayback Machine (step 3a) | Passive for the target. Your domains go to the Internet Archive |
| TXT and MX records of your domains | DNS (step 3a) | Passive (DNS only) |
| SPF, DKIM and DMARC records of your domains | DNS lookups to your domains' name servers (step 3a), opt-in | DNS only. The name servers see the lookups; no mail server is contacted |
| Names built from known ones | DNS queries to your domains' name servers (step 3a) | Active, opt-in |

**Duplicates.** A product seen twice on one endpoint is one row. Names are
matched through the aliases in `config/components.yaml`, so `Apache/2.4.49`
from a header and `Apache HTTP Server:2.4.49` from httpx are one row, with both
sources listed. A bare mention (such as `PHP` from a cookie) is folded into the
versioned row for the same product when there is only one version.

**Where it shows.** The drawer's **Technology** tab shows the software bill, the
favicon and JARM fingerprints (with how many other endpoints in the run share
each), and the start-page screenshot when there is one.

### Where each name came from, and the rendered page

**Found by** (a column in the grid, shown by default) says where each name came from:
the subfinder sources that returned it, such as `crtsh`, `you entered` for a name or
address you typed, `neighbour reverse DNS` and `Shodan InternetDB` for the passive
checks in section 5, `wordlist brute force` for a guess from your wordlist,
`Wayback Machine` for an archived name that still resolves, and `name permutation`
for a name built from known ones. A name whose only evidence
is an address's reverse DNS has no entry. Sources are recorded from the scan that found
them, so a scan run before this column existed shows nothing in it.

**Keyed sources.** Some passive sources need an API key. Keys go in subfinder's provider file,
which is subfinder's own format, not EagleScope's. To add them:

1. Write `config/subfinder.yaml` in subfinder's provider-config format (`github`, `shodan`,
   `virustotal`, `securitytrails` and the others it lists). The file is git-ignored.
2. In `docker-compose.yml`, uncomment `SUBFINDER_CONFIG: /app/config/subfinder.yaml`, then rebuild.
   The file is in the mounted `config` folder, so it survives a rebuild.

EagleScope never reads or stores the keys: it only points subfinder at the file, and a missing
file is reported in the scan's progress messages. Each keyed source receives the domain names of
the scan, which the preflight says. **Found by** then shows which sources answered, so you can
see which keys earn their place. Keyed sources have their own rate limits, and subfinder applies
them.

For **Deep** scans, the page is read after its JavaScript has run, in the same browser
visit that takes the screenshot, so it costs no extra request. Where the first response
had no page title (a client-rendered app often has none), the title comes from the
rendered page, and technology found in the rendered page is recorded with the source
`rendered page`. A real title from the first response is never replaced.

### Re-checking endpoints

A re-check asks more of endpoints the scan has already found. It never
discovers anything: it adds no endpoints and creates no run, so the estate
totals, the scale check and "what changed" are not affected.

Open an endpoint's **Technology** tab, or tick rows in the endpoint grid and
choose **Re-check…**. Both use the same panel. Pick the techniques and run.
The checks run in the background: the panel shows progress (`Checking… 3 of 8`),
and you can close it and come back. The results appear when the job finishes.

| Technique | Status | On by default |
|---|---|---|
| Fingerprint: the start page again (server, technologies, favicon, JARM, software bill) | Active | No |
| Certificate: one TLS handshake, subject, issuer, validity | Active | No |
| DNS and reverse DNS: resolve the name, or reverse the address | Passive (DNS only) | Yes |
| Shodan InternetDB: what Shodan indexed for the address | Passive for the target. The address goes to Shodan | No |
| Wayback Machine: old URLs under your domains | Passive for the target. The domains go to the Internet Archive | No |
| TXT and MX records of your domains | Passive (DNS only) | No |
| SPF, DKIM and DMARC records of your domains | DNS lookups to the domains' name servers, opt-in. No mail server is contacted | No |
| Names built from known ones under your domains | Active (DNS queries to the name servers), opt-in | No |
| Deep fingerprint: published version files | Active | No |
| Screenshot: start page in headless Chromium | Active, needs Chromium | No |

Rules:

- At most 25 endpoints per request. The request returns at once with a job id
  (HTTP 202); the checks run on a background thread. A job is kept in memory, so
  a server restart loses the job's progress, though checks already stored remain.
- Each technique keeps **one** observation per endpoint. A new check replaces
  the old one, and the drawer shows the time of each.
- A failing technique is recorded as failed with its reason. The others still run.
- A technique whose tool is not installed on the scanner is recorded as
  skipped, not failed.
- An endpoint that is not in the chosen run is reported as missing.
- A job whose checks crash is reported as failed with the reason.

---

## 6. From a file to findings: ingest

`eaglescope/ingest/pipeline.py` turns a scan CSV into stored results:

1. **Read** (`loader.py`) — accepts httpx output, with its CSV columns.
2. **Normalise** and **classify** (`normalize.py`, `classify.py`) — one row per
   endpoint, with its environment, port class and hosting kind.
3. **Correlate** (`correlate.py`) — attaches DNS, network and certificate data
   when the scan collected it.
4. **Score** (`scoring/engine.py`) — applies the rules in `config/rules.yaml` to
   each endpoint, then rolls endpoints up into one score per host.
5. **Quality gates** (`quality.py`) — refuses or flags runs that look
   truncated, or that differ hugely in size from the previous run, unless
   you confirm them.
6. **Diff** (`diff.py`) — compares with the previous run of the same project:
   new, gone and modified assets.
7. **Store** (`ingest/store.py`) — writes the run, endpoints, assets, IP
   addresses, DNS records, certificates and findings to SQLite. Rollups and
   time series are built alongside.

Ingest is also reachable from the upload form on **Scans & projects**, from the
command line (`eaglescope ingest scan.csv --project <name>`), and from
`eaglescope watch`, which ingests files dropped into a folder. Each upload
records the checksum of its file; the same file is refused unless you force it.

### Labels

Every finding is `confirmed`, `probable` or `possible`:

- **confirmed** — a product-specific string or hash that nothing else emits.
- **probable** — a distinctive title or technology combination.
- **possible** — a generic word that other products also use.

A version banner alone never raises a finding above `possible`.

---

## 7. The Overview, Asset Overview and the Discovery Graph

**All assets** is the leaderboard: every endpoint, highest risk first, with
every column available through **Columns**. The chips narrow the same data;
they never change the source.

**Group by domain** shows each registrable domain (for example `jarnobaselier.nl`) as one row,
with its host count and worst risk. Click the row to open its hosts (`www.`, `ftp.` and the others).
Grouping loads up to 2,000 rows at once; narrow the view with filters when a scan has more.

**Scan quality** sits above the host table. It asks whether this scan is complete
enough to read its scores. Each check states its value, its threshold and why it
matters:

- **Endpoints answered**: at least 90% of endpoints gave an HTTP status.
- **Hostnames resolved to an address**: at least 90% have an IP address. A scan
  of a CSV that lacks an address column fails this, and says so.
- **Pages with a title**: at least 50%. A soft check, since many services have none.
- **Endpoints with software evidence**: at least 50%. Product searches and watches
  see only these. Older runs have none.
- **Scan finished completely**: a truncated scan fails this.

All five passing reads as good, three or four as fair, two or fewer as
poor. A failed check is a reason to re-scan or re-check, not a verdict on the estate.

**Risk posture** shows **residual risk**: 100 minus the residual index on the
Methodology tab. Higher is worse, as every score in the app is. The stored index
and the posture alerts still use the index, where higher is better.

**Highest-risk hosts** shows, for each host, its total score and three parts:
**Exposure** (out of 30), **Hygiene** and **Sensitivity** (each out of 25), and
**Known exploitation** (out of 20, products on CISA's list). Each part is the worst
endpoint's in that area, so the parts do not always add up to the total. **Coverage** is the least-collected endpoint's share of the checks
that could run. A host below 60% shows as partly assessed.

**Discovery Graph** draws how things connect. It shows:

- **Hosts** as circles, coloured by their worst finding (red for critical or
  high, blue when there is nothing serious, grey for a name seen only as a
  CNAME target).
- **IP addresses** as squares, with their reverse-DNS name.
- **Certificates** as triangles, only when two or more hosts present them.
- **Lines** for: resolves to, CNAME to, reverse DNS name, and shares
  certificate.

Click a node to see its connections. Its neighbours stay highlighted and the
rest dim. The **Largest map** selector sets the node limit (150 to 1000). Past
the limit, the map keeps in-scope hosts with the highest risk and says how many
it left out.

The map is built only from stored data. DNS and certificate links appear only
when the scan collected DNS and TLS data. A scan without those steps still
shows hosts, and the screen says why the map is sparse.

---

### Finding products and versions

Type `product:` in the grid's search bar, or use `--filter product:...` on the
command line, or send `"product": [...]` in the API's `filters`. One condition per
value:

| Example | Matches |
|---|---|
| `product:PHP` | any version of PHP |
| `product:PHP>=7.4` | PHP 7.4 or newer |
| `product:PHP>=7.4 product:PHP<8` | PHP from 7.4 up to, not including, 8 |
| `product:PHP=7.4` | any 7.4.x (a short version matches its parts) |
| `product:PHP!=7.4` | a PHP that is not 7.4.x |
| `product:!PHP>=8` or `-product:PHP>=8` | no PHP 8 or newer |
| `product:WordPress<5.9` | WordPress older than 5.9 |

The **Legend** button beside **Apply** opens the same reference in the app. Each
example there can be clicked into the bar, and every searchable column is listed
with the text to start a condition on it.

Rules:

- Versions compare by their numbers: `7.10` is newer than `7.9`. Only the leading
  number is used, so `5.8-rc1` is 5.8. A version with no number (`latest`) matches
  `product:X` but never a range.
- Several values for **one** product must hold on the **same** software row.
  `product:PHP>=7.4 product:PHP<8` does not match an endpoint that has PHP 7.2 and
  PHP 8.1, because neither row is both. Values for **different** products are
  ANDed across the endpoint, so `product:PHP product:WordPress` needs both.
- Names are canonical. `php`, `PHP` and the aliases in `config/components.yaml`
  (such as `apache` for Apache HTTP Server) all match.
- The search covers the scan's software bill and the fingerprint and deep-check
  results of re-checks.
- While a `product:` filter is active, the grid has a **Matched software** column.
  Each match shows its product and version, then `· scan` for the scan's bill or
  `· re-check <date>` for a re-check, so you can see where and when it was found.
- **Coverage warning.** Only endpoints with software evidence can match a
  `product:` search. Runs from before the software bill was collected have none.
  When some endpoints in the run have no evidence, the grid shows a banner saying
  how many do. The CLI prints the same count to stderr.
- **A negated product includes endpoints with no evidence.** `product:!PHP>=8`
  matches every endpoint without PHP 8, including those that have no software
  data at all. Read a negated result with the coverage banner in mind.
- Negation works on columns too: `-env:prod` (or `env:!prod`) leaves out production.
- **Suggestions.** As you type in the search bar, a list offers column names,
  the values the current result has for a column (`env:p` lists `prod` with its
  count), and product names with endpoint counts (`product:P`). Arrow keys move
  through the list, Enter takes the highlighted one, and Escape closes it. With
  nothing highlighted, Enter applies the search as before.

### Product watch alerts

A product watch tells you when an endpoint **newly** runs a watched product since
the previous run, for example an old PHP coming back. Add one in the web app under
Scans & projects → Notifications for this project → Product watches, with a name, a severity and the
products to match, in the same form as the product: search (for example `PHP<8`).
Nothing is watched until you add one.

- It compares this run with the run before it, by scan start time. Only new
  matches alert. A match that stops is not reported.
- If either run has no software evidence, nothing is compared, and the alert
  says so. A comparison would otherwise call every match new.
- Each endpoint alerts once per watch, like findings, so an endpoint that stops
  and starts again is not re-sent. A watch that is not valid is reported in the
  alert's notes.
- Alerts go to the channels of the project, as other alerts do. Notifications stay
  off until the project's switch is on (see **Notifications**).
- A bad value is refused with a reason, for example
  `product PHP: 'latest' is not a version to compare with`. The API returns 400.

---

### Notifications

Each project sends its own notifications, to channels you set up in the web app:
Scans & projects → **Notifications for this project**. There is no installation-wide
setting: a project with nothing set up sends nothing.

**Turning them on.** Tick **Send notifications for this project**, choose what to
send, and save. Nothing is sent until that switch is on, so a new project is silent.

**What fires, and when you choose.** Each trigger has its own switch and its own
threshold. You can change any value:

| Trigger | Fires when | Setting |
| --- | --- | --- |
| New findings | A finding appears for the first time at or above a severity | Severity (default high), listing limit |
| New hosts | A name appears that no earlier scan of the project has seen | Listing limit (default 20) |
| Score rises | An endpoint's risk score rises by at least a number of points | Points (default 15), listing limit |
| Dangling DNS candidates | A candidate reaches a grade | Grade (default medium) |
| Posture drop | The posture index drops by at least a number of points | Points (default 3) |
| Product watches | An endpoint newly matches a watched product | Watches (see above) |
| Data quality | A scan is empty, truncated, or changed shape | none |

Every alert names the issues it found: the finding, the host and the change. A list
longer than its limit says how many more there were.

**When it is sent.** After each scan is stored: whether it was run from the web app, by
`scan` on the command line, or uploaded. The first scan of a project sends nothing,
because everything in it would look new. Each item goes to each channel **once**:
scanning again, or re-ingesting a run, does not repeat it.

**Channels.** Add a channel with a kind and a name:

- **Slack**: an incoming webhook URL.
- **Microsoft Teams**: a Workflows webhook ("Post to a channel when a webhook request is
  received"). Microsoft has retired the old Office 365 connectors, so an old connector URL
  will not work.
- **Discord**: a channel webhook URL.
- **Signal**: Signal has no webhook, so this needs a signal-cli REST bridge, for example
  `bbernhard/signal-cli-rest-api`, with your number registered. Enter the bridge address
  (for example `http://127.0.0.1:8080`), the sender number in international form
  (`+31600000000`) and one or more recipients (numbers, or a group id).
- **Generic webhook**: any URL that accepts a JSON POST. The whole alert is sent as JSON.

Use **Test** on a channel to send a test message to it alone. It is not recorded, so it
does not use up an alert. **Preview what would be sent now** shows the items the latest
scan would send, without sending anything. Sends that failed are listed under **Recent
sends**, with the reason.

**Hiding hostnames.** A channel outside the security team can be set to **Hide
hostnames**. The names are replaced with stable pseudonyms before anything leaves the
server, in every format.

**Keeping the addresses safe.** A webhook address is a credential. It is stored on the
server, the web app shows only its host (for example `https://hooks.slack.com/…`), and it
is never written to the audit log. Only an admin can add, change or remove a channel;
anyone signed in can read the settings. Addresses must use `https://`. Plain `http://` is
accepted only for a loopback address, such as a local Signal bridge.

**Limits.** At most 10 channels and 10 product watches per project. Email is not supported
yet.

### Dashboard charts

The executive page carries a set of charts under the headline numbers. All of them
are read from tables the scan already writes, and none changes a score:

- **Posture at a glance**: a radar of six axes, each 0 to 100, higher is better:
  endpoints answered, hostnames resolved, hosts without a critical or high finding,
  clean hosts, hosts without end-of-life software, and serving endpoints without
  cleartext. The previous run is drawn as a dashed shape.
- **Where the findings went**: a flow from the findings open at the previous run to
  still open, fixed, new, and open now. The totals reconcile: still open plus fixed
  is the previous run's open count, and still open plus new is the current count.
  It needs a previous run.
- **How long open findings have been open**: age buckets measured from the run that
  first saw each finding to today. Findings 90 days or older are stale. The median
  time to fix counts findings that have been resolved.
- **Scan health**: endpoints with no answer, hostnames with no address, collectors
  skipped and whether the scan finished. The scanner does not store timeouts as a
  separate reason, so "no answer" is the closest stored signal. Collector figures
  read "not recorded" for scans that predate collector tracking.
- **Hosts by environment**: a treemap of hosts grouped by environment, sized by their
  endpoints and coloured by their worst open finding. Only the 200 largest hosts are
  drawn, and the caption says how many.
- **Exposure against risk**: a bubble per host, across by exposed ports, up by open
  findings. The size is the endpoint count: the scan records no traffic, so the chart
  does not claim traffic.
- **Ports exposed**: hosts serving each of the top 15 ports, this run against the
  previous one.

Every chart has a **Show data table** button with the exact figures. Scan health also
appears on the Trends page as a **Scan health** group, so its change over time is
visible there.

The data comes from `GET /api/visuals` (see section 12). Runs ingested before this
version have no scan-health or port figures until the trends are rebuilt with
`eaglescope reindex`.

## 7b. Security scan: QuickScan

The **Security Scan** group in the sidebar, between Scanning and Specific Testing, holds
QuickScan, the AdvancedScan information page and **Reports**.

**QuickScan** runs two tools against one top domain:

- **Nmap** checks the 100 most common ports (TCP connect, version detection) with
  non-intrusive NSE scripts only. Brute-force, denial-of-service, intrusive,
  exploit and fuzzing scripts are excluded.
- **OWASP ZAP** (baseline) spiders the site for up to three minutes, to a depth of three
  and ten children per page, and runs passive checks on what it finds. It does not
  attack anything: an active scan is not part of QuickScan.

The **Domain** dropdown lists each **top domain** (`example.com`) of the project's latest scan,
with its **subdomains** indented under it (`↳ api.example.com`). A scan can aim at the top domain
or at one subdomain. IP addresses and hosts outside the latest scan are not offered.

**Who may scan.** Admins and operators. Viewers see the page but cannot start a scan.

**Authority.** A scan needs one of:

- an agreement in force that lists **QuickScan** (see Agreements in Specific
  Testing: tick *QuickScan vulnerability scans* when signing). Required while the
  site's agreement requirement is on, which is the default; or
- where agreements are not required, a tick on the page: *I have been given the
  authority to scan these domains*. The scan record keeps who ticked it and when.

Starting a scan is refused, with the reason, if neither applies. Refusals and starts
are written to the audit log.

**Running.** Only one QuickScan runs at a time, across the whole installation. A request
while one is queued or running is refused with 409, and the page disables Start until it
finishes. A scan that has been queued or running for over an hour is marked failed so it
cannot block the others. The page refreshes while a scan is active. Each scan records its status, who asked, when it started and
finished, and any error. A scan that fails says why.

**QuickScan dashboard.** The top of the QuickScan page has three charts, drawn from the
scans' stored summaries (kept on the record, so they survive a removed report):

- **Findings over time:** one stacked bar per finished scan, split into High, Medium and Low ZAP alerts.
  The line is the number of open ports Nmap found, on the right-hand axis.
- **Exposure by target:** each scanned domain or subdomain, sized by open ports and coloured by its
  worst ZAP alert, using its latest scan. Targets with no open ports are not drawn.
- **Scan coverage:** every top domain and subdomain against the date of its last scan. Dashed boxes
  have never been scanned. Edge colour shows age: within a week, a month, three months, or older.

Each chart has a data table behind "Show data table". Scans from before this change get their
summary from their report file the first time the dashboard loads.

**PDF report.** Each report on the Reports page has a **PDF** button. It opens the report as a
printed page with the EagleScope logo: who asked and on what authority, a summary of the findings by
risk, each kind of finding explained (what it means, how to fix it, the references, every place it was
seen, and the evidence), the open ports, and how the scan worked. Use the browser's **Print or save
as PDF** button to make the file. Everything taken from the scanned site is escaped, so the page is
safe to open. Repeated findings are grouped, so a finding seen on 40 pages appears once.

**Reports.** Each finished scan writes one JSON file, named
`<date>_<domain>_QuickScan.json` (a second scan of the same domain on the same day gets
the time in its name too). The report holds the authority, the tool versions, the
Nmap results (ports, services, script output), the ZAP alerts (name, risk, URL,
evidence, solution, CWE and WASC ids), and a summary. The **Reports** page has two sections,
**QuickScan Reports**. Each report can be viewed in the browser,
downloaded, or removed. Removing a report is admin only: the file is deleted, the scan stays in the
history, and the removal is recorded in the audit log. Reports live in `data/reports/`.

**Management report.** It lives on the **EASM Reports** page, in the EASM section, not on the Security Scan reports page. It opens a printable
EASM status report for the latest scan of the project, with the EagleScope logo: a posture gauge, the
key numbers, risk and findings, exposure, protection, devices by type, the ten riskiest hosts, themes
to act on, end-of-life software, finding age, change since the previous scan and a "how much to trust
this" section. Use **Print or save as PDF**, or **Download HTML**. Its numbers come from the same
calculations as the Overview and dashboard. A median with no data shows "no data yet", not zero.

**Image.** The image now includes Nmap, Java (the Debian default runtime) and OWASP ZAP
2.17.1. ZAP's download is checked against the SHA-256 digest published with the release.
The image is larger as a result.

**Limits.** ZAP starts from `https://<domain>/` only. A site that answers only on plain
HTTP is not spidered. A scan that takes too long is stopped and recorded as failed
or cut short, and the report says which.

## 7c. AdvancedScan (information page)

The **AdvancedScan** item in the Security Scan group opens an information page. It explains an AI penetration test of
one website or web app: how a test runs, what a report contains (a sample finding is shown), and what you receive.
The **Order an AI pentest at eaglescope.io** button opens the website. Tokens are sold on the website, and this
installation does not start or sell AdvancedScan scans. The page makes no network calls.

## 7a. Devices and open ports

**Devices** (Asset Overview → Devices) lists every host of the run as one device, with its type,
its product, its services and its worst risk.

- **Type.** The highest-priority kind among the host's services and its recognised panel:
  network and security device, remote access, management console, database, file transfer, IoT,
  webmail, web service, other. The rules are in `config/devices.yaml`.
- **Product.** Named only when a panel fingerprint recognised it (for example FortiGate, Citrix
  NetScaler, Cisco ASA). A device we cannot name says *Unidentified*. We never guess a product
  from a port number.
- **Services.** Every open port the scan found. A non-web port (SSH, RDP, VPN and so on) is shown
  in bold. Ports not in the rules are shown by number only.
- **Filters.** Type chips (with the count for the whole run), product, port, a free-text search,
  and *Non-web services only*.
- **Discovery Graph.** *Devices only* keeps the device hosts and the connections between them.
  The details panel names the device type of a selected host.

**Open ports are kept per run.** The port scan (naabu) finds every open host:port, web or not. Until now
only the web ones were kept. Runs from before this change show only web services, and Devices says so.
A new scan is needed to see SSH, RDP, VPN and other non-web services.

**What the scan can see.** The port scan checks the ports in its profile. The "wide" profile does not
include SSH, RDP, SNMP or IPsec. The "devices" profile adds the TCP ports of SSH, RDP and the others;
SNMP and IPsec are UDP and still need a UDP probe. UDP services (SNMP, IPsec) need a UDP probe, which is not part of the
standard scan yet. A device that answers only on an unscanned port does not appear.

## 7c. Licence and the free trial

EagleScope runs in one of two modes.

- **Free trial** (no licence). One apex domain may be scanned: a registrable domain such as
  `example.nl`, not its subdomains. Only basic scanning works. Verify checks (Nuclei), QuickScan,
  and scheduled scans are greyed out in the sidebar and refused by the API. A banner on
  each page says what unlocks with a licence. IP addresses and ranges are refused.
- **Licensed.** The features named in the licence work, within its domain limit, until its expiry date.

**Activating a licence.** An admin opens **Settings → Licence**, pastes the licence key (it looks like
`ESL-XXXX-XXXX-XXXX-XXXX`) and presses **Activate licence**. EagleScope contacts the licence server
(`https://licence.eaglescope.io` by default), receives a signed licence and stores it. The installation then
checks the licence **once a day**, and **Check now** checks it straight away. Only the licence key and a random
installation id leave the machine. No scan data, host names, reports or account details are sent.

An installation without internet access can instead install a signed token by hand: open **Installation
without internet access** in the same card and paste the token. A token installed by hand is not checked
online, so it lasts until its expiry date.

Only an admin sees the licence and changes it. The licence server address can be changed in the same card,
for testing only.

**When a licence stops working.** If the key expires, is changed, belongs to another installation or is
damaged, the installation falls back to the free trial and Settings shows the reason. Nothing is deleted:
reports, scans and history stay.

**What is and is not protected.** Features are checked on the server, not only hidden in the browser. The
check that matters most is in the server code, which a determined person can change. Paid features that
must stay protected are planned to move to a private package that is delivered only after activation. Until
then, treat the open-source build as the trial.

**What the daily check does.** A check that the server refuses (the licence is revoked, expired, or has become
stale, or belongs to another installation) returns this installation to the free trial on the spot, and the
reason is shown in Settings. A check that cannot reach the server changes nothing, so a licence survives a
temporary outage or a payment problem until its expiry date.

**One licence, one installation.** A licence is active on one installation at a time. While it is active
there, it cannot be activated on another installation. If the active installation has not contacted the
licence server for **14 days**, the licence becomes **stale**, and it can then be activated on another
installation. The licence provider can also set a licence to stale by hand.

## 7d. Export and import: backups and upgrades

**Settings → Data** holds a full backup of the installation: users and their roles, settings, projects,
scans, schedules, reports, raw captures, evidence, wordlists and the licence. Only an admin can use it.

- **Export.** Type your password and press *Download export*. You get one zip file. Each file in it is
  listed in its manifest with a checksum. The database is copied while the server runs, so it is
  consistent. The setup key is not included; a new installation keeps its own.
- **Import.** Choose the zip, type your password, type `IMPORT` and press *Replace all data*. Nothing may
  be running. The import is checked first: the format, every checksum, every path, the database's
  integrity, and the version. An export made by a newer EagleScope is refused, with a message to update
  first. An older export is upgraded automatically when it is imported.
- **Undo.** Before anything is replaced, the current data is saved to `exports/pre-import-*.zip` in the
  data folder. Import that file to go back.
- **Sign in again** after an import. The sessions in the imported data may differ from the ones you had.

The export holds password hashes, MFA secrets and API tokens. Store it like a password, and delete copies
you no longer need. Every export and import is recorded in the audit log.

**Who sees what.** Settings is for admins only. Other roles open **My account** from the bottom of the
sidebar, where they change their own password and API tokens. The licence and the data export are admin
only in the API too.

## 7e. Disclaimer, Docs and Data Security

**The disclaimer.** The first time someone signs in to an installation, EagleScope shows the disclaimer
and asks them to choose **I Agree & Continue**. The application stays locked until they do. The server
refuses every other request until the disclaimer is accepted, so the screen cannot be skipped. The
acceptance is recorded in the audit log with the name of the person who gave it.

The disclaimer is asked again after a **major** upgrade (1.x to 2.0). Minor and patch releases do not ask.
The text is in `eaglescope/disclaimer.py`.

**Agreement by use.** Using EagleScope means you automatically agree to our Terms of Service, our
Data Processing Agreement and our Security Testing Agreement, all on the website. These apply from the
first use. A signed **Agreement** in the application (section 12b) is a separate, project-specific
permission to test named endpoints. It does not replace those terms.

**Docs.** The **Docs** item (Overview section) lists the documents shipped with the installation and shows
each one in the browser: the manual, the **upgrade manual** and the changelog. The page
reads only those three documents. The files are `manual.md`, `changes.md` and `docs/upgrade-manual.md`.
The Data Security document is published on the website, not in the app.

The **Data Security** document, published on our website, is the one to read before you enable the AI features. In short: EagleScope keeps your
scan data on your own machine; we store only licence information on our servers; AI features send data to
an outside provider, which is based in Brazil and processes requests with partners in other countries. The
document states this plainly and explains your responsibility.

**Upgrading** is described in the **upgrade manual**. Read it before a major upgrade.

## 8. Scheduled scans

A schedule rescans one project's targets on its own. Presets are hourly, daily
and weekly, at a chosen time in the browser's time zone. Each schedule carries
the same port choice as a manual scan; a custom list is saved as its expanded
ports, so the schedule keeps scanning the same ports.

Schedules run inside the server process, on a scheduler thread. A schedule
that would probe more hosts than its approval limit is skipped and the skip
reason is recorded, rather than probing unattended.

Manage schedules from **Schedules**.

---

## 9. Scoring and rules

**Editing the weights.** An admin can change each rule's points and each bucket's
cap at the bottom of **How scoring works**. The changes are kept in `weights.yaml` in
the data folder (`eaglescope-data` in Docker), not in `config/rules.yaml`, so the
team's rules file stays as it was written and the app does not need to write to the
config folder. Each change is checked before it is saved, and the previous set is
kept as `weights.previous.yaml`. New scans use the new numbers at once. Existing
scores update when you run `eaglescope rescore`, which re-derives every stored run
from its archived file, so it can take a while.

**How to read a score.** Every risk number is higher when it is worse. A rule
adds points to one of four buckets: exposure (how reachable it is, capped at
30), hygiene (how well maintained, capped at 25) and sensitivity (how valuable to
an attacker, capped at 25), and known exploitation (a product CISA lists as
exploited, capped at 20). An endpoint's score is the sum after modifiers, and
a host's total is its worst endpoint's, plus up to 10 for breadth. The bands
(critical, high, medium, low, info) are fixed in `config/rules.yaml`.

**Missing data is not a pass.** A rule that needs data this scan did not collect
is skipped. It adds nothing, so an endpoint nobody checked for a protection can
score lower than one where the protection was checked and found absent. Coverage
on the host table and the scan quality card show how much was checked. The
numbers are not raised to compensate, because that would change every stored
score.

**Weights are judgement.** The points come from `config/rules.yaml`, not from
measured outcomes. `eaglescope rules coverage` shows how the bands fall across
the estate. Nothing yet compares scores with findings that turned out real.

- `config/rules.yaml` holds the scoring rules: each rule has a condition on
  stored fields and a weight. `eaglescope rules` lists and validates them.
- `config/fingerprints.yaml` holds the panel and product fingerprints.
  `require_title: true` means a panel only matches when its title matches.
- `config/takeover.yaml` holds subdomain-takeover providers.
- `config/ports.yaml` classifies ports (Cloudflare alias ports, TLS-only ports,
  categories).
- `config/catalogue.yaml` records where the detection data came from and when
  it was last reviewed. `eaglescope catalogue status` says whether a review
  is due. `MAINTENANCE.md` has the procedure.

Changing a config file takes effect on the next ingest, or after
`eaglescope rescore`. A rebuild is needed only if you bake the config into a
new image, which the Docker setup does not.

---

### Known exploited products (CISA KEV)

CISA publishes a list of CVEs it has seen exploited in the wild. EagleScope keeps
a local copy and checks each endpoint's detected products against it.

- **Get the list:** `eaglescope kev sync` downloads it from CISA over HTTPS.
  On a host with no internet access, copy the JSON file there and run
  `eaglescope kev sync --file path/to/known_exploited_vulnerabilities.json`.
  `eaglescope kev status` shows how many CVEs are loaded and when they were taken.
- **Nothing is looked up during a scan.** The copy is read at ingest, so a scan
  sends nothing to CISA and needs no connection. The list is global, so it is
  shared by every project.
- **What counts as a match:** a detected product whose name equals the KEV product
  name, or the vendor and product run together (`PHP Group` + `PHP` matches a
  detected `PHP`). Matching is exact, so `Jenkins` does not match `Jenkins Command
  Line Interface`. Generic names such as `Multiple Products` never match.
- **Version check.** KEV has no version ranges, so they come from NVD. Run
  `eaglescope kev ranges` once to look up each CVE in NVD's API and store the
  ranges it marks vulnerable. Then each match is judged against the detected
  version of that product:
  - **affected**: the version is inside a vulnerable range. This is `KEV_AFFECTED`,
    probable confidence, the strongest signal.
  - **not affected**: NVD has ranges for the product and the version is outside
    them. The CVE is left out of the findings, and the summary says how many were.
  - **unknown**: no version was detected, or NVD has no ranges for the product. The
    finding says "version not checked" and the product-only rules apply, at
    possible confidence.
  A version is taken from the component list (`tech_versions`) or the web server
  version. Ranges are matched on the vendor and product in NVD's CPE, which must
  agree with the detected product name.
- **Scoring:** `KEV_AFFECTED` (20 points, critical), `KEV_RANSOMWARE` (14 points,
  high, where CISA records known ransomware use and the version was not checked)
  and `KEV_LISTED` (8 points, medium) add to the known-exploitation bucket. They all
  share the `vuln` family with the banner rule, so a host that matches both counts
  the larger one in full and the other at 30%.
- **Recalibration:** when this was added, the exposure cap went from 40 to 30,
  hygiene and sensitivity from 30 to 25, and known exploitation became 20, so the
  caps still total 100. A KEV match sits in its own bucket, because a host already
  at the exposure cap would otherwise hide it. On the demo scan, the critical band
  went from 2 hosts to 3, and the score of every host with no KEV match fell by up
  to 10 points. Run `eaglescope rescore` after syncing, so stored scores use the
  new rules.
- **Limits:** the NVD ranges are only as good as NVD's configuration data, which
  is incomplete for some products. A product that is detected without a version
  cannot be checked. The list and the ranges are not refreshed automatically, and
  a run does not record which catalogue version it used.

### Versions for the KEV-listed products

A version match is only as good as the version detected, so the products on
CISA's list get their version from three places, in this order:

- **Passive headers.** `X-Jenkins` gives Jenkins's version on any response, and
  the existing `Server` and `X-Powered-By` rules give Apache and PHP. Nothing extra
  is sent.
- **Deep fingerprint (opt-in, active).** One GET each for Grafana's `/api/health`,
  Jenkins's `/login` page, Tomcat's root page, and the Confluence and Jira login
  pages (`/login.action` and `/login.jsp`, which carry the version in an
  `ajs-version-number` meta tag). This runs when the scan had that option on, or a
  re-check ran the `deep` technique.
- **Names.** CISA writes Confluence's name several ways. `config/kev_products.yaml`
  lists each name so that a detected "Confluence" reaches all of them. Matching is
  still by exact name, so the aliases are the only way a name reaches another.
- **Component rows.** The matcher uses the same (product, version) rows as the
  product table, so a version seen by either route decides the match.

**Apache.** HTTP Server is covered without a probe: its `Server: Apache/2.4.x`
header is read on every response and named "Apache HTTP Server". The aliases
reach its five KEV entries and CVE-2021-40438 (listed under "Apache"). Tomcat has
its root-page probe. ActiveMQ, Solr, Airflow and Struts have no version on a page
that is public without authentication: ActiveMQ's and Solr's admin pages need a
login, Airflow's version endpoint is an API, and Struts shows nothing. Those matches
stay unknown.

Not covered, and why: Microsoft Exchange and SharePoint send version headers,
but SharePoint's header is only a minimum build, which would mark a patched server
as affected, and Exchange's build numbers do not yet match NVD's version
format. Fortinet, VMware vCenter and Zimbra show no version on their login
pages without authentication, so a probe there would be a guess. Windows and
Apple products are not reachable over HTTP. Those matches stay unknown.

Versions that are not detected leave the match "unknown", which the product-only
rules score. Re-checks run after a scan is ingested, so a version a re-check finds
does not change that scan's findings until the next scan.

## 10. Data and storage

**Store the data on an encrypted volume.** EagleScope keeps scan results, hostnames, IP addresses,
certificates, reports and evidence. These can contain personal data, for example names and e-mail
addresses in certificates, pages and DNS records. Keep the data folder (`/data` in Docker) and any
backup or export on an encrypted disk or volume (for example LUKS, BitLocker or an encrypted cloud volume),
and limit access to it. This is your responsibility as the operator.

### Software bill of materials (EagleScope Pro)

`docs/sbom.cdx.json` is the software bill of materials of the full image, in CycloneDX 1.5 (JSON). It lists
every component the image contains: the Python packages, the operating-system packages, the scanner binaries
(subfinder, httpx, dnsx, mapcidr, tlsx, naabu, nuclei) and their versions, nmap, OWASP ZAP, Java, and the
browser libraries that are bundled with the application. Components whose version is not recorded in the
image are marked `unknown`; the bundled browser libraries (Preact, Hooks and htm) are of this kind.

Security teams use an SBOM to check for known vulnerabilities in each component. Load the file into any
CycloneDX-capable scanner, or read it as plain JSON.

To regenerate it after an image build, with the container running:

```bash
python3 tools/make_sbom.py eaglescope docs/sbom.cdx.json
```

- Database: `eaglescope.sqlite` in the data directory (`/data` in Docker).
  Schema changes are numbered migrations in `eaglescope/db/migrations/`,
  applied once, in order, and tracked with `PRAGMA user_version`. Never edit a
  migration that has shipped; add a new one.
- Re-check observations are in `endpoint_checks` (migration 017), one row per
  project, endpoint and technique. Re-check screenshots are kept in
  `data/evidence/rechecks/<project id>/`, one file per endpoint. Deleting a
  project removes that folder with its runs' evidence folders, and so does
  **reset everything**.
- Screenshots are kept in `data/evidence/<run key>/screenshot/`, outside the
  database. Only their relative path is stored on the endpoint. Deleting a run
  deletes its evidence folder.
- Archived scan files are kept with the database; `eaglescope store compact`
  prunes old archives and keeps every computed result.
- `eaglescope store verify` checks the database for inconsistency.
- Deleting a project removes its runs, assets and schedules. Deleting a run
  removes only that run.

---

## 11. Command line

The `eaglescope` command is installed inside the container, so run each command through it from the folder
that holds `docker-compose.yml`: `docker compose exec eaglescope eaglescope <command>`. Use `-i` with `exec`
when a command reads standard input, and copy files into the container with `docker compose cp` first. The
README has examples. Without Docker (development), run `eaglescope` directly after `pip install -e .`.

```text
eaglescope init | doctor | config | validate
eaglescope scan TARGET... --project NAME --authorised [--profile web|common|wide|devices] [--no-subfinder] [--no-neighbour-ptr] [--shodan-internetdb] [--wayback] [--saas-dns] [--email-auth] [--permutations] [--deep-fingerprint] [--screenshots] [--brute-force WORDLIST [--brute-rate N]]
eaglescope ingest FILE --project NAME [--label L] [--kind baseline|weekly|monthly|adhoc]
eaglescope watch FOLDER
eaglescope serve [--host H] [--port P]
eaglescope runs | query | findings | inventory | trends | report
eaglescope export-html | workbook
eaglescope score explain | rescore | rules
eaglescope kev status | sync [--file F | --url U] | ranges [--refresh] [--limit N] [--cve ID | --cve-file F]
eaglescope catalogue status | coverage | validate | list
eaglescope store verify | compact
eaglescope suggest-httpx
```

`eaglescope <command> --help` shows each command's options. For example, every
PHP 7.x endpoint in a project:

```text
eaglescope query --project NAME --filter 'product:PHP>=7.0' --filter 'product:PHP<8' --columns endpoint_key,webserver
```

Each `--filter` takes one `product:` value from section 7 (the two values above
must hold on the same software row, so both go in one `--filter` each, as shown).
Other filters use `column=value`, `column!=value`, `column>=n`, `column<=n`, and
several can be given in one `--filter`, separated by commas.

Custom port lists are available in the web UI only. The `scan` command takes the named profiles.

**Targets from standard input.** A single `-` in place of the targets reads them from standard
input: one or more per line, separated by spaces or commas, with `#` starting a comment:

```text
cat hosts.txt | eaglescope scan - --project NAME --authorised
```

It refuses to start if no pipe is attached, so it cannot wait on a terminal by accident.

**Hosts out.** `eaglescope query --project NAME --format hosts` prints the matching hosts, one per
line and each once, for another tool. The `--filter` and `--search` options apply as they do to
the other formats.

---

## 12. The web API

The full list of routes for this edition is in the app under **Docs → API reference**. It is generated
from the running installation, so it always matches what this build offers.

All `/api/*` routes need a signed-in account. A browser holds a session cookie and
sends a CSRF token on every write. A script sends an API token as
`Authorization: Bearer esk_…`. `/`, `/healthz`, `/api/auth/status`, `/api/auth/login`
and `/api/auth/setup` are open. Anyone without a sign-in gets `401`.

| Area | Routes |
|---|---|
| Projects | `GET /api/projects`, `POST /api/projects`, `GET /api/projects/<slug>/stats`, `DELETE /api/projects/<slug>` |
| Runs | `GET /api/runs`, `DELETE /api/runs/<id>` |
| Uploads | `POST /api/ingest` (an httpx CSV), `GET /api/ingest/<job>` |
| Scans | `GET /api/scan/tools`, `GET /api/scan`, `POST /api/scan`, `GET /api/scan/<job>`, `POST /api/scan/<job>/approve`, `POST /api/scan/<job>/cancel` |
| Schedules | `GET /api/schedules`, `GET/POST /api/projects/<slug>/schedules`, `PATCH/DELETE /api/schedules/<id>`, `POST /api/schedules/<id>/run-now` |
| Endpoints | `GET/POST /api/endpoints/query`, `GET/POST /api/endpoints/facets`, `GET /api/endpoints/<key>` (includes `components`, `fingerprints`, `screenshot`), `GET/POST /api/endpoints/export` (`format=csv`, `json`, or `txt` for one host per line) |
| Gallery | `GET /api/gallery`: endpoints with a screenshot, riskiest first. `limit` (up to 200), `offset`, `q` (host or title). Each picture comes from `GET /api/evidence/screenshot` |
| Wordlists | `GET /api/wordlists`; `POST /api/wordlists?name=NAME.txt` (operator; the body is the raw text); `DELETE /api/wordlists/<name>` (operator). Used by brute force, section 4 |
| Evidence | `GET /api/evidence/screenshot?endpoint=<key>` (the PNG, only from the run's evidence folder) |
| Re-checks | `GET /api/recheck/techniques` (the catalogue), `POST /api/endpoints/recheck` (`project`, `run`, `endpoints`, `techniques`; returns 202 with a `job_id`), `GET /api/recheck/jobs/<id>` (state, progress, results), `GET /api/recheck/screenshot?project=&endpoint=` |
| Query suggestions | `GET /api/endpoints/products?project=` (product names with endpoint counts) |
| Summary and history | `GET /api/summary`, `GET /api/exec`, `GET /api/visuals` (dashboard chart data: age, scan health, radar, flow, treemap, bubble, ports),  `GET /api/risk`, `GET /api/hosts`, `GET /api/changes`, `GET /api/diff`, `GET /api/trends`, `GET /api/history/<key>`, `GET /api/quality` |
| Findings and scoring | `GET /api/findings`, `POST /api/findings/<id>/status`, `GET /api/score/<key>`, `GET /api/rules` |
| Network | `GET /api/network/summary`, `/ips`, `/ips/<ip>`, `/cidrs`, `/cidrs/<cidr>`, `/discovered` |
| Scoring weights | `GET /api/scoring/weights` (any signed-in role); `PUT /api/scoring/weights` (`{"points": {rule: n}, "caps": {bucket: n}}`; admin, audited, refused unless the file validates) |
| Certificates | `GET /api/certs`, `GET /api/certs/<sha256>` |
| Graph | `GET /api/graph/<kind>/<key>` (one node's neighbours), `GET /api/graph/map` (the whole map) |
| Inventory | `GET /api/inventory/<kind>`, `GET /api/ownership`, `GET/POST /api/views`, `DELETE /api/views/<id>` |
| Exports | `GET/POST /api/export/workbook` |
| Accounts | `GET /api/auth/status`, `POST /api/auth/setup` (first admin, with the setup key), `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/password` |
| Users (admin) | `GET/POST /api/users`, `POST /api/users/<id>/role`, `…/disable`, `…/enable`, `…/reset-mfa`, `…/reset-password` |
| Tokens | `GET /api/tokens` (`?all=1` for admins), `POST /api/tokens` (`name`, `days`, `scope`; shown once), `POST /api/tokens/<id>/revoke` |
| Disabled domains | `GET /api/projects/<slug>/disabled`, `POST /api/projects/<slug>/disabled` (`values`; operator), `POST /api/projects/<slug>/disabled/enable` (`values`; operator: enables several, returns `enabled` and `missing`), `DELETE /api/projects/<slug>/disabled/<value>` (operator) |
| Verify policy | `GET /api/verify/policy`: `{"agreement_required": true or false}` for any signed-in role |
| Agreement switch | `PUT /api/settings/agreements` (`{"agreement_required": true or false}`; admin): turns the agreement requirement for Verify on or off, and is audited |
| Scan import | `POST /api/scan/import` (multipart `file`, optional `project`): reads a .txt, .csv or .xlsx and returns the targets, the skipped count and the disabled ones. Starts nothing. |
| Run archive | `POST /api/runs/<id>/archive`, `POST /api/runs/<id>/unarchive`. `GET /api/runs` hides archived runs; `?archived=1` shows all, `?archived=only` shows only archived |
| Projects (more) | `POST /api/projects` (create), `GET /api/projects/<slug>/agreements` |
| Verify (Nuclei) | `POST /api/verify/preview`, `POST /api/verify/runs`, `GET /api/verify/runs`, `GET /api/verify/runs/<id>`, `POST /api/verify/runs/<id>/cancel`, `GET /api/verify/results` |
| Verify templates | `GET /api/verify/templates`, `GET /api/verify/templates/<id>`, `POST /api/verify/templates` (save an own template, YAML body), `POST /api/verify/templates/<id>/archive`, `POST /api/verify/templates/<id>/unarchive`, `DELETE /api/verify/templates/<id>` (unused own only), `GET /api/verify/templates/export`, `POST /api/verify/templates/import`, `POST /api/verify/templates/draft` (AI, when enabled) |
| Agreements | `GET /api/projects/<slug>/agreements`, `GET /api/projects/<slug>/agreements/<id>/document`, `POST /api/agreements/<id>/revoke`, `POST /api/projects/<slug>/agreements/<id>/activate` (admin: run under this one), `POST /api/projects/<slug>/agreements/automatic` (admin: back to the automatic choice). Signing needs an authenticator code, so it is done in the web app, not with a token. |
| Create a signing link (admin) | `GET/POST /api/projects/<slug>/agreement-drafts`, `PUT …/<id>`, `POST …/<id>/cancel`, `POST …/<id>/link`, `POST /api/projects/<slug>/agreements/<id>/amend` |
| Notifications | `GET/PUT /api/projects/<slug>/notify`, `POST …/notify/targets`, `PATCH|DELETE …/notify/targets/<id>`, `POST …/notify/targets/<id>/test`, `GET …/notify/preview`. Target URLs are credentials: only full tokens reach them. |
| Audit (admin) | `GET /api/audit?limit=` |
| Reset | `POST /api/reset` (needs the confirmation phrase) |

Every route that takes `run` accepts a run id, a run key, or `latest`. `latest` skips archived runs;
an archived run is still reached by its id or key.

**Token scopes.** A token is created with a scope, and the scope is set when it is made:

| Scope | What it can do |
|---|---|
| Full (default) | Everything the owner's role can do, as before. |
| Read only | Every `GET`. No writes. |
| Scan | Read, plus start and cancel scans, upload CSVs, create projects, schedule scans, re-check endpoints, and archive or unarchive runs. |
| Verify | Read, plus preview and start Nuclei runs and cancel them. |

No scope reaches tokens, users, the audit log, settings, reset, notification targets, or agreement
and signing-link writes. A narrower token that tries anything else gets `403`, and the attempt is
audited. A token still acts with its owner's role: a Verify token owned by a viewer cannot start a
run, because starting one needs the operator role.

**Disabled domains.** A domain or address that you disable gets no traffic: no scan, scheduled
scan, re-check or Nuclei run. A disabled domain also covers its subdomains, and an address covers
only itself. Results found before stay in the history.

You can disable a name in four places:

- **Newly discovered** (What changed): each row has **Disable**. It takes effect at once, and the
  notice offers **Undo**.
- **The endpoint drawer**: **Disable this domain** under Host. A domain disabled above it shows
  "disabled with NAME", and only that domain can be enabled from there.
- **The results grid** (Asset Overview): tick rows, then **Disable domains**. Also **Enable domains**, which
  skips any domain that is disabled only because a domain above it is.
- **Scans & projects → Disabled domains**: type one name per line, or several separated by commas,
  spaces or semicolons, and press **Disable**. Tick several names, or **Select all**, then
  **Enable selected**. **Enable all** clears the list. Each change has an **Undo**.

Enabling a name deletes its entry. The same can be done with the API: `POST /api/projects/<slug>/disabled`
(`{"values": [...]}`), `POST /api/projects/<slug>/disabled/enable` (`{"values": [...]}`), and
`DELETE /api/projects/<slug>/disabled/<value>`. These need the operator role and a full token.

Why this is needed: a scan finds subdomains again every time, so a domain that you only remove from a
run, or delete, comes back on the next scan unless you disable it. A scan that lists a disabled domain
as a target is refused, a Nuclei run or re-check on one is refused, and a scan drops disabled names it
discovers before it probes them. A command-line scan obeys the disabled domains of the project named
with `--project`, in the same way: a disabled target is refused before anything is scanned. Without
`--project` there is no project, so nothing is disabled.

**Importing targets.** In the scan form, **Import .txt, .csv or .xlsx** reads a file and adds the
domains, addresses and ranges to the target box. Nothing is scanned by the import. One entry per line in
a .txt file, and any cell in a .csv or .xlsx file. Headers, notes and other text are skipped, and the
form tells you how many were skipped and which imported names are disabled. The file is limited to
5 MB and to 5000 targets.

**Archiving a run.** Archive hides a scan run from lists and from `latest`, and keeps it with its
results and exports. Unarchive brings it back. Use this instead of `DELETE /api/runs/<id>`, which
removes the run for good. Archive and unarchive are recorded in the audit log.

**Verify over the API.** Starting a Nuclei run is two calls. The preview returns the plan and a hash
that the run must match, so the run covers exactly what was previewed:

```
# 1. Preview: which endpoints and templates, and how many need confirming
curl -s -X POST http://127.0.0.1:8099/api/verify/preview \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"project":"acme","endpoints":["api.acme.example:443"],"templates":["composer-config"]}'

# 2. Start, sending back the preview hash. Above 500 endpoints also send confirm_count.
curl -s -X POST http://127.0.0.1:8099/api/verify/runs \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"project":"acme","endpoints":["api.acme.example:443"],"templates":["composer-config"],"preview_hash":"<hash from step 1>"}'
```

A run is refused with `403` unless an agreement covering those templates is in force for the
project (see "Agreements" above). Poll `GET /api/verify/runs/<id>` for progress and
`GET /api/verify/results?run=<id>` for the findings. Nothing starts without an agreement, whatever
the token's scope.

---

## 12b. Verify with Nuclei: agreements, runs and the API

Verify runs check endpoints for specific known issues with
[nuclei](https://github.com/projectdiscovery/nuclei), using templates the customer
has agreed to. The web screens are under **Specific Testing (Nuclei)** (section 3; Agreements sit under Overview); this section
describes the rules and the API behind them. Using EagleScope already means you agree to our Terms of Service,
Data Processing Agreement and Security Testing Agreement (section 7e). An agreement here is the
project-specific authorisation that each check needs. The design is in `docs/verify-with-nuclei-plan.md`.

**Choosing the agreement.** A project can have several valid agreements. On the Agreements page an admin
uses **Run under this one** on any agreement in force today; it is then marked *running now (chosen)*, and
Run checks, the API and the preview use it. **Use automatic choice** returns to the newest valid agreement.
A chosen agreement that is revoked, or whose dates pass, is not used until it is valid again, and the
newest valid one takes over in the meantime.

**The text customers read.** Under **Settings → Signing page text** an admin edits two texts: one shown
above the choice on links that allow all tests, and one for links with specific tests. An empty box uses
the built-in default, and **Use the default texts** puts both back. Text is plain text, up to 1500
characters. The statement stored with each signed agreement does not change with these texts.

**Run checks: Preview, then Start.** Preview is required, and it is not a leftover step. It works out
exactly which endpoints and templates the run will cover, and it returns a preview hash. Start is only
accepted with that hash, so the run covers exactly what you previewed. If you change the selection after
previewing, the preview is out of date and you must preview again. For a large run, Preview also asks you to
type the number of checks before Start is allowed. Removing Preview would remove that check.

**What the results show.** Each endpoint and template pair gets one row in History, with one of four results:
**matched** (the template found what it looks for; the row then shows the matched URL, which matcher fired,
and the values nuclei extracted), **not matched** (nuclei ran the template and it did not match; the URL and
evidence are blank), **error** (the check could not run; the evidence column gives the reason), or **skipped**.
A not-matched row means no finding for that URL. It does not prove the page is absent: check the template's
path and the URL it requested.

**Nothing runs without an agreement, unless you switch the requirement off.** A project needs a
signed agreement in force before a verify run or a re-check. An admin can switch that requirement off
under **Settings → Agreements for Verify (Nuclei) checks**, or with `PUT /api/settings/agreements`
(`{"agreement_required": false}`). Off, a check needs no agreement: any active template can check any
endpoint of the project's latest scan, and a re-check needs none. The agreement then plays no part, and
runs are recorded with no agreement. Domains you have disabled still get no traffic. Switch it on again
to bring the rule back; existing agreements are kept either way. The switch is recorded in the audit log
as `agreement.switch`. `GET /api/verify/policy` tells you the current state.

Agreements are the default and the stronger setting: the scope, the tests and the re-check techniques are
then limited to what the customer signed. An admin signs it, confirming an authenticator
code. The agreement names:

- the customer, a scope note, and the start and end dates (at most 365 days);
- the templates it covers, each pinned by hash, and the re-check techniques it covers;
- the statement the signer accepts (version 1, stored with the agreement).

A template that changes after signing is no longer covered, and a new agreement is
needed. Revoking an agreement stops runs and re-checks under it at once. By default the newest
agreement in force is the one used. An admin can choose another one: **Run under this one** on a
valid agreement makes it the one the project runs under, and it is marked **running now (chosen)**.
**Use automatic choice** puts the default back. A chosen agreement that is revoked or ends stops
being used, and the newest valid one takes over until the choice is made again.

```bash
# sign (admin; code = the current 6-digit code from the admin's app)
curl -s -X POST http://127.0.0.1:8099/api/projects/acme/agreements \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"customer":"Acme Ltd","scope":"Public web estate listed in the SOW",
       "valid_from":"2027-01-10","valid_until":"2027-03-10",
       "templates":["eagle-git-config-exposed"],"techniques":["dns","tls"],
       "accept":true,"code":"123456"}'
# revoke
curl -s -X POST http://127.0.0.1:8099/api/agreements/3/revoke \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"reason":"customer withdrew"}'
```

**Templates.** There are three kinds in the library:

- **Starter** templates, in `config/verify_starter/`: git repository configuration,
  the Apache `server-status` page, and a `phpinfo()` page. They were written for this
  project, not taken from the upstream library, so they need a review before a customer
  agreement relies on them.
- **Curated** upstream templates, listed in `config/verify_curated.yaml` with the sha256
  of each file, the upstream commit and the licence (MIT, in
  `config/verify_curated/LICENSE-nuclei-templates.md`; see THIRD-PARTY-NOTICES.md). Six are listed: SVN, Mercurial and
  `.gitmodules` exposure, a VS Code folder, Go `expvar` debug output, and Composer files.
  Each entry loads only when a reviewer has filled in `reviewed_by` and `reviewed_on`,
  and the file still matches its hash. Until then they are not in the library.
- **Own** templates, saved or imported by an admin. An own template cannot use the id of a
  starter or curated template.

Every template passes the gate before it is stored, and again before a run.

Every template passes a gate before it is stored, and again before a run. It refuses
a template that:

- uses any protocol other than `http` (code, JavaScript, headless, network, file, DNS);
- makes anything other than GET or HEAD, or more than 5 requests. Each path in a block
  counts as one request, so a block listing six paths is refused;
- has a payload, fuzzing or attack section, or a request body;
- has a blocked tag (`dos`, `fuzz`, `intrusive`, `brute-force`, `rce`, `sqli`, `xss`,
  `exploit`, `oast`, `ssrf`, `xxe`, `lfi`, `file-upload`, `default-login`);
- refers to an interactsh (callback) server, or to a variable other than `BaseURL`,
  `RootURL`, `Hostname`, `Host`, `Scheme` or `Port`.

The rules live in `config/verify.yaml`. A refusal says which rule it broke.

**Managing own templates (admin only, API).**

```bash
# save one template (the body is the YAML; 201 created, 200 unchanged or updated)
curl -s -X POST http://127.0.0.1:8099/api/verify/templates \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/yaml" --data-binary @mine.yaml
# read it, as JSON or as YAML
curl -s http://127.0.0.1:8099/api/verify/templates/eagle-mine
curl -s "http://127.0.0.1:8099/api/verify/templates/eagle-mine?format=yaml"
# archive it: kept for past results, refused for new agreements and runs
curl -s -X POST http://127.0.0.1:8099/api/verify/templates/eagle-mine/archive -H "Authorization: Bearer $TOKEN"
# export a set as a zip (with a manifest), and import a zip (multipart field 'file')
curl -s -o templates.zip "http://127.0.0.1:8099/api/verify/templates/export?ids=eagle-mine,exposed-svn" -H "Authorization: Bearer $TOKEN"
curl -s -X POST http://127.0.0.1:8099/api/verify/templates/import -H "Authorization: Bearer $TOKEN" -F file=@templates.zip
```

Editing is a save of the new text. It creates a new hash, and the old text stays
stored under its hash, so a past run still resolves to what it ran. An agreement pins
the hash it was signed for, so a template edited after signing needs a new agreement.
An import reports one result per file: `created`, `updated`, `unchanged` or `refused`
with the reasons. Names must be plain (`eagle-thing.yaml`), and a zip is limited to 200
files and 4 MiB unpacked. The manifest is informational; every file is checked again.

**The Verify section (web).** It has four tabs:

- **Run checks.** Shows the agreement the project runs under. The endpoints of the latest
  scan are listed, and **nothing is selected until you pick it**: tick one, two, or as many as
  the check needs. There is no select-all, so a run never covers the whole project by accident.
  A filter narrows the list for picking; **Select all** picks every endpoint in the list (up
  to 5000), and **Clear selection** empties it. Then tick the
  templates the agreement covers, set the rate and threads, and **Preview**. The preview shows the agreement, the endpoint and request
  counts, the estimated time, and whether nuclei is installed. Above 500 endpoints you type
  the count to confirm. **Start checks** is refused if you change the selection after the
  preview. Progress updates as the run goes; **Cancel** stops it after the batch in progress.
- **History.** Every run for the project, newest first. Click a run for its results, which
  can be filtered by host, template and result. A run started while another is going does
  not replace it.
- **Agreements.** The project's agreements and their status. Admins can sign one (customer,
  scope, dates, the templates and re-check techniques it covers, the statement, and a
  current authenticator code) and revoke one. Other roles see the list only.
  - **All current and future tests.** Tick this at the top of the template list and the
    agreement covers every active template, including ones added later. Nothing has to be
    ticked, and a run uses whatever is active on the day it starts. Each template still passes
    the gate, and re-check techniques are still chosen separately.
  - **Amend.** Amend… on a signed agreement prepares a draft prefilled from it. The signed
    agreement stays in force until the amendment is signed. Nothing signed is ever edited.
  - **Run under this one.** Only for an admin, and only for an agreement that is in force today. It
    stays the one used until you choose another or use the automatic choice.
  - **Document.** Opens a printable page of the agreement: the customer, scope, dates, the
    tests covered, who signed it and when, the signing browser and IP, and the statement.
    Print it, or save it as PDF.

**Agreements: end date.** Tick **No end date (valid until revoked)** to make an agreement that
never expires by date. It stays in force until an admin revokes it. The 365-day limit does not
apply to it.

**Agreements: amend.** Amend… prepares a draft from a signed agreement, filled in with its name,
dates, scope, tests and techniques, and opens it for editing. Change what you need, then make a
signing link for the amendment. The signed agreement stays in force until the amendment is signed.

**Create a Signing Link (the customer signs without an account).** Under Agreements, admins prepare
the agreement's terms, then make a link:

1. **Prepare.** Customer, scope and dates. Tick **Let the customer choose all current and
   future tests** to offer it. The specific tests and re-check techniques listed are what
   the customer may pick from. A draft is checked when it is saved.
   Under **Security scans the customer may tick**, tick QuickScan to offer
   them. A link can offer scans alone: with no tests ticked, the customer signs for the scans only.
   The customer sees the offered scans pre-ticked and may untick them; they cannot tick a scan the
   link did not offer.
2. **Make the link.** Type a password for the customer and choose how many days the link
   lasts (1 to 30). The link is shown once. Send the link and the password in separate
   messages. The password is not shown again. Making a new link replaces the old one, and
   editing a draft's terms stops links already sent.
3. **The customer signs.** The customer opens the link, enters the password, and reads the
   statement and the text above the choice. If the draft offered **Allow all current and future
   tests**, the page shows no choice at all: the contract covers every test, and the customer only
   types their name and clicks **Agreed**. The text above the choice is one of two that an admin
   can change under **Settings → Signing page text**: one for all-tests links, one for specific-tests
   links. Empty boxes use the built-in defaults, and **Use the default texts** puts them back. Otherwise the page shows the tests the sender allowed, and the customer
   ticks the ones they accept. They type their full name and click **Agreed**. The page then
   goes to the top and shows a green "Signed" confirmation. The signed agreement appears in the
   Agreements table, marked "by the customer", with the time, IP address and browser.

**Create a Signing Link on your LAN.** A link is built from the address in **Settings → Address for signing
links**. You choose the scheme (`http://` or `https://`) and the host (a domain name or an IPv4 address,
for example `192.168.1.20`). The port is always **8099**, the port this server listens on, and it cannot be
typed in; the server stores `http://192.168.1.20:8099`. Set the address first. If it is empty, links use the address
you are using, which is often `localhost`, and customers on other machines cannot open them.
The server must also listen on that address. By default it listens on this machine only. To let your
LAN reach it, create a `.env` file next to `docker-compose.yml` with
`EAGLESCOPE_BIND=192.168.1.20` (your machine's LAN address), then run `docker compose up -d`.
This also makes the admin sign-in reachable from the LAN, so do it only on a network you trust.
Keep the sign-in behind a strong password and an authenticator app.

The link is safe to send, but treat it as a credential. The server keeps only a hash of it.
Five wrong passwords lock the link: ask for a new one. A link works once, and it expires at
the end of its days. The signing page sends no referrer, so the link is not passed to
other sites. The customer's page reads no account data, and only shows the agreement for the
draft the link is for.
- **Templates.** The library, with source, hash and status. Admins can **Edit** own
  templates (saving shows the gate's reasons if it refuses), archive them, export the active
  set as a zip, import a zip with a result for each file, and remove an own template that nothing
  uses (see "Removing a template" below).
  **Starter and curated templates show "Copy to edit".** Their ids are reserved, and their
  reviewed text stays as it is. The button loads a copy under a new id (`<id>-copy`, or the
  next free number), and saving creates your own template from it. The copy needs its own
  agreement before a check can use it.
- **Draft with AI (optional).** When an admin has set up the AI assistant (below), describe a
  check in plain words and the model drafts the template. The draft is loaded into the editor
  and goes through the gate. Nothing is saved or run until you save it and start checks.

**The AI assistant.** Optional, off until set up. Admins set it under **Settings → AI assistant**.
Three features share one provider: drafting a template (above), **asking the grid a question in
plain words**, and **explaining a rule in plain words**.

- **Providers.** Anthropic (Claude) and OpenAI are cloud services; each needs an API key. **Ollama**
  and **OpenAI-compatible servers** (LM Studio, llama.cpp, vLLM) run on a machine you name, and
  need no key (Ollama) or an optional one. Pick the provider; for a local one, enter its server
  address, such as `http://127.0.0.1:11434`.
- **The model list** loads from the provider once a key or address is saved: press **Load models
  from the provider**, then pick one. You can also type a name.
- **Local servers and Docker.** EagleScope in Docker reaches the host with
  `http://host.docker.internal:11434`, which the compose file maps. Inside the container
  `127.0.0.1` is the container itself. Ollama listens only on 127.0.0.1 by default, so on the host
  set `OLLAMA_HOST=0.0.0.0` (or the docker bridge address) before it can be reached from the
  container. Only put the address of a server you trust here: the server calls whatever address an
  admin sets, and that address can be any host the server can reach.
- **It uses API credits for cloud providers.** A Claude.ai or ChatGPT subscription does not include
  API access. A local server costs nothing per call.
- **What is sent, per feature.** A **draft** sends the description you type. A **question** sends
  the question and the column names and descriptions from the catalogue, never data. An
  **explanation** sends the rule's own text (its title, the static explanation, the fix), never a
  host, URL, or finding. **Validate finding** sends the names and points of a host's checks, its port, status
  code, response class and technology names. It never sends the host name, its address, the page title or any
  response content, and it is asked only when you press the button. **Recording a verdict** sends the check's
  name, severity and family, and the output you pasted after redaction (see below). Do not type customer names
  into a question or a description.
- **Asking the grid.** Type a question in the box above the grid and press **Ask**. The answer is
  turned into a filter that the grid applies, with a sentence saying what it finds. Each filter is
  checked against the same rules as the search bar, so an unknown column is refused and nothing is
  applied. **Undo the question** puts back the previous filter.
- **Explaining a rule.** In **Risk**, open a rule and press **Explain in plain words**. The text is a
  plain reading of the rule and does not change the score.
- **Validate finding.** In the drawer of a host, the **Validate finding** tab appears only while the AI assistant
  is on, between Overview and Why this score. Press **Explain this score** to get a plain explanation of the score
  and the commands that check it yourself. The AI is asked only then, and the call counts toward the daily limit.
  It receives the names and points of the checks, the port, the status code, the response class and the technology
  names. It does **not** receive the host name, its address, the page title or any response content. The
  **What was sent** panel shows exactly what went. The commands come from a fixed, reviewed list and only read
  (`curl -sI`, `openssl s_client`, `dig`, `nc -vz`). The AI never writes a command.
- **Recording what a command showed.** Under the commands, choose a check and paste the output of one command.
  **Preview what is sent** shows the text after redaction: the host name, addresses and e-mail addresses are
  replaced by labels, and the output is cut at 4,000 characters. Redaction cannot see a name that is not the
  host itself, so read the preview before you send. **Send to AI and record** asks the AI for a verdict:
  **Confirmed**, **Not reproduced** or **Inconclusive**, with the reason and the one line it relied on. The
  record keeps the verdict, the reason, that line, the command, a SHA-256 fingerprint of the output and its
  length. **The pasted output is not stored.** Who judged it, and when, is in the list under the form. The
  call is audited (`score.ai.verdict`) and counts toward the daily limit.
- **What comes back is checked, not trusted.** A draft goes through the gate, and any classification
  block is removed, so a draft cannot name a CVE. A question's filter goes through the grid's own
  compilers. An explanation is shown as text and changes nothing.
- **The key** is stored on the server and never shown again. A key belongs to the provider it was
  entered for: changing the provider without a new key drops the old one, so it is never sent to a
  different service. The environment variable `EAGLESCOPE_AI_API_KEY` overrides a saved key and is
  sent to whichever cloud provider is set. Only admins can see or change the settings.
- **Counting.** One daily limit, **AI calls per day**, counts every call to the provider across the
  three features, including ones that fail, so the limit cannot be bypassed by failures. The audit
  log records each call and its outcome, never the question, the description, or the key.

**Adding and removing templates.** Templates are only ever added by a reviewer, and
removed by archiving. There is no delete: an archived template stays stored, so past
results still point at it.

*Adding an own template (admin, web).* Open Verify → Templates. Under "Edit or add an own
template", choose **New from example** to start from the skeleton, or paste a template.
**Save template** runs the gate. A refusal names the rule it broke (see `config/verify.yaml`);
fix the template and save again. The id must be new: it cannot be a starter or curated id,
or an archived one.

*Adding several at once (admin, web).* **Import a zip** takes a zip of template files and
reports a result for each one. **Export active templates (zip)** makes the matching zip.

*Adding a starter template (repository).* Put a `.yaml` file in `config/verify_starter/`. It
must pass the gate, and it is stored the next time the library is synced. Such a template
has been written for this project, so review it before a customer agreement relies on it.

*Adding a curated upstream template (repository).* The file is copied from the upstream
library and is not written here, so the review is the important step:

1. Copy the file to `config/verify_curated/<name>.yaml`, unchanged.
2. Record its hash: `sha256sum config/verify_curated/<name>.yaml`.
3. Add an entry to `config/verify_curated.yaml` with `id`, `file`, `upstream_path`, `sha256`,
   and leave `reviewed_by` and `reviewed_on` empty.
4. Read the template, run `nuclei -validate -t config/verify_curated/<name>.yaml`, then fill in
   `reviewed_by` and `reviewed_on`. Only a reviewed entry is loaded; a file whose hash does not
   match is refused.
5. Commit and rebuild the container. The next time the library is read, the template is loaded.

*Removing a template.* Two steps, because the config and the library are separate:

- **Remove it** in Verify → Templates (admin), with **Remove**. This deletes an own template for
  good, but only when no agreement, signing draft, past run or past result uses it. A template
  that is in use cannot be removed; **archive** it instead. An archived template stays stored,
  and new agreements and runs cannot use it, and its id cannot be reused.
- **Reviewed (starter and curated) templates** cannot be removed in the app, because the next sync
  would restore them. Archive them, or remove their source as described below.
- **Remove the source** (optional). Deleting a starter file or a curated entry stops it being
  loaded again. It does **not** archive what is already stored, so archive it as well.

Agreements pin each template by its hash. A template that changes after an agreement is
signed is no longer covered by it, so a new agreement is needed for the new version.

On an endpoint, the drawer's **Technology** tab has a **Verified** section with each result,
the run, who started it and the agreement it ran under.

Viewers see every screen read-only.

**Findings from verify results (phase 4).** A host where a check **matched** a template
that declares a CVE in CISA's KEV catalog (`info.classification.cve-id`) gets a
**confirmed** finding, `KEV_VERIFIED`, at critical severity and 25 points. It sits beside
the version-based `KEV_AFFECTED` finding and does not replace it. A `not_matched` result
never removes a finding. The check confirms the issue on the host, not from a version.

- The finding appears as soon as the run finishes, and it stays open until a scan no longer
  sees the host. Acknowledging it keeps it acknowledged.
- The endpoint's risk score counts it at the next scan. Scores are computed at ingest, so
  the score on the current scan does not change until then.
- The library holds no KEV-linked templates yet. A curated or own template only produces this
  finding if it declares a KEV CVE. A template is never linked to a CVE by guesswork.

**Runs.** Preview first, then start the same selection with the preview's hash:

1. `POST /api/verify/preview` with `project`, `endpoints` (keys from the scan),
   `templates`, and optionally `rate` and `concurrency`. It returns the agreement,
   the request count, an estimate in minutes, whether a typed confirmation is needed,
   and a `preview_hash`.
2. `POST /api/verify/runs` with the same body, plus `preview_hash`. If the run is
   above 500 endpoints it also needs `confirm_count` set to the number of endpoints.
   A changed selection is refused with `409`.
3. `GET /api/verify/runs/<id>` shows progress and counts. `POST .../cancel` stops
   it after the batch in progress.
4. `GET /api/verify/results?project=…&endpoint=…` lists each template's result for
   an endpoint: `matched`, `not_matched`, `error` or `skipped`, with the matched URL and
   a short evidence excerpt (secrets masked).

Each run keeps its own results. A new run never overwrites an earlier one. There is
no cap on the number of endpoints. Endpoints are sent to nuclei in batches of 25,
and each run records the nuclei version it used.

Nuclei runs with fixed arguments and no shell: no update check (`-duc`), no
interactsh callbacks (`-ni`), no httpx probing (`-nh`), its own temporary home folder,
and only the copies of the selected templates. Rate defaults to 60 requests a second
(maximum 150) and concurrency to 24 (maximum 50); both are set in `config/verify.yaml`.

If nuclei is missing, the doctor reports it as optional, and a run is refused with
`503`. A run left running by a stopped server is marked `interrupted` when the server
starts again.

**Re-checks now need an agreement too.** `POST /api/endpoints/recheck` is refused
with `403` unless an agreement is in force and covers every technique asked for.
Re-checks need no separate confirmation.

## 13. Code map

```text
eaglescope/
  cli.py                 command line
  server.py              Flask app, sign-in gate, serves the SPA
  edition.py             which build runs, Pro or Trail (shared code asks this)
  entitlements.py        what an installation may do; the Trail always has the trial limits
  pro/                   the licensed features (verify, QuickScan, security reports, schedules,
                         licence, AI, management report). Only Pro has this folder.
  accounts.py            accounts, passwords, MFA, sessions, tokens, audit
  auth.py                setup key (creates the first admin only)
  licensing/             licence tokens: signature check, trial fallback, feature checks
  config.py              resolves paths and settings
  api/routes.py          the web API
  api/_db.py             per-request database and run resolution
  scan/options.py        typed scan options, port profiles, argv builders
  scan/runner.py         the scan pipeline and its activity reporting
  scan/executor.py       runs a scan and ingests the result
  scan/scheduler.py      recurring scans
  scan/tools.py          finds the scanner binaries
  ingest/pipeline.py     CSV to stored run
  ingest/loader.py       reads httpx output
  ingest/correlate.py    DNS, network and certificate correlation
  ingest/components.py   merges products across sources into one software bill per endpoint
  scan/evidence.py       passive component detection from stored responses (6a)
  scan/deep.py           opt-in active probes for published files (6b)
  scan/bruteforce.py     manual DNS brute force: wordlist cleaning, storage and limits
  scan/recheck.py        technical re-check of known endpoints: technique registry, runners, observations
  query/products.py      product: filter syntax, compiled to SQL over the software bill and re-checks
  query/versions.py      version keys, so 7.10 sorts after 7.9 in SQL
  ingest/store.py        all SQLite writes
  ingest/diff.py         run-to-run changes
  scoring/engine.py      scores endpoints and hosts
  scoring/rules.py       loads and validates config/rules.yaml
  query/                 the endpoint query language and facets
  export/                workbook, HTML snapshot, redaction
  notify/                webhook and Slack alerts
  db/migrations/         numbered schema migrations
  static/app/            the web UI (Preact + htm, no build step)
  static/css/            tokens (light and dark colours), app styles
  templates/index.html   the page shell
config/                  all detection, scoring and classification data
tests/                   pytest suite
```

### The web UI

The UI is plain ES modules in `eaglescope/static/app/`, with Preact and htm
vendored in `static/vendor/`. There is no npm and no build step.

- `main.js` — the app shell: sections, sub-tabs, hash routing (a section id opens its
  first sub-tab), project picker. The page body sits inside `boundary.js`.
- `brute.js` — the brute-force panel in the scan form: the switch, the stored and uploaded
  wordlists, and the rate.
- `boundary.js` — the error boundary: a panel that fails to draw shows a message and
  leaves the rest of the app working.
- `disable.js` — disabled domains: the matching rule (the same as the server's), the
  hook that loads a project's list, bulk disable and enable, and the inline notice with Undo.
- `store.js` — the only place that calls the API.
- `theme.js` — light and dark theme, and the theme toggle.
- `auth.js` — the access-key screen.
- `exec.js` — the Asset Overview, its chips, and the Discovery Graph chip.
- `modern.js`, `icons.js` — the sidebar and shell, and the icons they share.
- `settings.js` — Settings: the site address, the signing page text, the agreement switch and AI.
- `verify.js` — Specific Testing (Nuclei): Run checks, History, Agreements and Templates.
- `risk.js` — How scoring works and the editable weights. `views.js` holds the Overview page.
- `static/sign/` — the signing page a customer opens from a link. It is a plain script, not part of the app.
- `connections.js` — the Discovery Graph layout and drawing.
- `scan.js` — the scan form, progress panel and activity panel.
- `ports.js` — the port picker shared by the scan and schedule forms.
- `schedule.js` — the schedule form and the schedules list.
- `views.js`, `grid.js`, `facets.js`, `drawer.js` — the leaderboard table,
  filters and detail drawer.
- `risk.js`, `history.js`, `inventory.js`, `network.js`, `certs.js` — the
  remaining screens.

Colours come from `static/css/tokens.css`. Every colour in the app goes
through a token, so light and dark theme changes need to touch only that file.

---

## 14. Testing

```bash
python3 -m pytest              # everything
python3 -m pytest tests/test_scan.py -k naabu
```

Some tests need the real scanner binaries and skip without them.

The web app is JavaScript, so the browser tests load it in headless Chromium through
Playwright. Both files skip with the reason when Playwright or Chromium is missing.
The CI `browser` job installs Chromium and fails if a browser file skips, so a broken app
cannot pass unnoticed. The browser files are `test_ui_parser.py`, `test_ui_smoke.py`,
`test_ui_modern.py` and `test_ui_sign.py`.

- The screenshot gallery is covered by `tests/test_gallery.py`; hand-off and triage (host lists,
  Found by, rendered titles) by `tests/test_handoff.py`; the new-host alert by
  `tests/test_new_hosts.py`; and brute force, wordlists and their roles by `tests/test_bruteforce.py`.
- `tests/test_ui_parser.py` checks the query bar's parser, suggestions and legend.
- `tests/test_ui_modern.py` checks the new layout: every page opens, both themes work, the command
  palette navigates, and the sidebar reaches every
  page in a narrow window. With `EAGLESCOPE_SHOTS` set it writes screenshots.
- `tests/test_ui_sign.py` runs the signing page in a browser for an all-tests link and a specific-tests
  link: no choice is shown for all tests, the page scrolls to the top after signing, and the
  confirmation shows.
- `tests/test_agreement_choice.py`, `tests/test_sign.py`, `tests/test_scoring_weights.py` and
  `tests/test_verify_library.py` cover the agreement choice, the signing links and texts, the saved
  weights (including that a saved weight shows in the rules at once), and the template library.
- `tests/test_ui_smoke.py` is the smoke test. It signs in with a session cookie on a sample
  scan, then opens every page, every Overview view and every drawer tab. It fails on an uncaught
  page error, on an error panel, on a loading state that never ends, on a typed section
  address that does not open its first tab, and on a drawer that does not close with Escape.
  A page that is added to the app needs its address added to `PAGES` in that file.

To run the browser tests on your own machine: `pip install playwright`, then
`playwright install chromium`, then `pytest tests/test_ui_parser.py tests/test_ui_smoke.py`.
To use a Chromium you already have: `EAGLESCOPE_CHROME=/path/to/chromium pytest ...`.

`doctor` checks the scanners too. A `httpx` on PATH that is not ProjectDiscovery's
(the Python httpx command, for example) is flagged as WRONG, with the reason. Tests
for that are in `tests/test_tool_identity.py`. The fake
binary tests in `tests/test_scan.py` check the port lists sent to naabu and
httpx without any network traffic. JavaScript is checked for syntax with
`node --check` on a copy of each file, since the browser loads the modules
directly.

---

## 15. Keeping this manual current

Some features exist only in EagleScope Pro. The Trail is built from the Pro
source by `tools/make_trail.py`, so a Pro-only feature is written under a `pro`
folder and never in shared code. A change to shared code is also made in the
Trail; see MAINTENANCE.md, "Pro and Trail".

When a change alters how the tool behaves, update, in the same change:

- **manual.md** — the part of the manual that describes it.
- **README.md** — if the change is user-facing.
- **MAINTENANCE.md** — if it changes how detection data or its review works.
- **changes.md** — always, with what changed, why, the files, and any step
  needed after pulling.
- **prompt.md** — the brief for other AI assistants. Update its layout,
  conventions, and current-state sections.
