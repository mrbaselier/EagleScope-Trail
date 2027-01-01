# Changes

A running log of changes to EagleScope, newest first. Each entry says what
changed, why, and anything you need to do after pulling it.

## 2027-01-01 (Update Package: compose fix)

- **Fixed: the Update Package carried an external data volume.** The compose file in the package named the
  developer's Pro volume as external. A customer's Trail installation does not have that volume, so the upgrade
  would fail. The volume is now the project's own volume again, and the Trail keeps its own data. A test keeps the
  external volume out of the package.
- **Action needed:** the package in `EagleScope Update Package` was rebuilt and signed again with the same version
  (1.1.1), and the copy on the VPS in `/srv/licence/releases` must be replaced. Any copy of 1.1.1 made before this
  date carries the fault and must not be used.

## 2026-12-31 (hybrid release signing)

- **Update Package signing is hybrid.** `tools/release_signing.py` signs SHA256SUMS with Ed25519 and ML-DSA-65. A release
  is genuine only when both signatures verify. `tools/make_update.py --release-key <BASE>` signs the package and ships
  `SHA256SUMS.sig`, `RELEASE_PUBLIC_KEYS.txt` and the verifier `release_signing.py`. Without the key the build stays
  unsigned, and the install notes say so.
- **Release key:** the release key exists (key id `795c2b9b`). Keep its two private key files offline and encrypted. Build
  every release with `--release-key`. The 1.1.1 package in `EagleScope Update Package` is signed with it, and the verifier
  confirms both signatures and every file.
- Tests: `tests/test_release_signing.py` (13 tests, throwaway keys). The Pro-only marker is set in `make_trail.py`.

## 2026-12-30 (AdvancedScan page)

- **The AdvancedScan page is built out.** It explains how a test runs (an attack-path animation, then four steps),
  shows a sample report with a made-up finding, and links to the website to order. Prices are not shown in the
  application; they are on eaglescope.io. The page makes no network calls and works offline.
- Nothing to do after pulling it. Animations stop when the system asks for reduced motion.

## 2026-12-30 (licence)

- **Licence changed to the EagleScope License** (`LICENSE`). EagleScope may be used, but not modified, redistributed
  or reverse engineered. The MIT notice for the code derived from FrogScope moved to `THIRD-PARTY-NOTICES.md`, where
  that code keeps its MIT licence. The SBOM now names the EagleScope License.
- Account and licence documents updated (Terms, Testing Agreement, privacy notice); private persons ask for immediate
  start on the buy form (clause 4.9).

## 2026-12-23 (release signing and the licence server)

- `tools/release_signing.py`: signs the Update Package's `SHA256SUMS` with a release key and verifies the whole
  package. Pro only. The release key is separate from the licence key and is never in a repository.
- Licence server: the public API is limited per address (`LICENCE_RATE_PER_MINUTE`, default 30). Limit reached: `429`.
- Licence server: a nightly copy of the licence database, checked for integrity, before the restic backup.

## 2026-12-23 (online licence activation)

- The licence server's production key (`prod-1`) is built into the code. Licences are checked only against the keys
  built into the release.
- The `EAGLESCOPE_LICENCE_PUBKEYS` environment override is removed, from the code and from the compose file. An
  environment variable can no longer add a trusted key.

- Settings → Licence: enter the licence key and press **Activate licence**. EagleScope activates it with the
  licence server and checks it once a day. **Check now** checks straight away. A hand-typed token is kept under
  *Installation without internet access*. The server address can be changed there for testing.
- Only the key and the installation id are sent. The key is never written to the audit log.
- A refusal from the server returns the installation to the trial and shows the reason. An outage keeps the licence.
- New routes: `POST /api/license/activate`, `POST /api/license/check`, `PUT /api/license/server`. Admin only.
- Migration 045 adds the licence key, server, last-check time and notice to the settings.
- Pro only. The Trail build has no activation code.

## 2026-12-22 (requirements and platforms)

- README *Requirements*: Linux (tested), Windows 10 22H2 or 11 with Docker Desktop and WSL 2 (not yet tested), macOS
  Intel with Docker Desktop (not yet tested), macOS Apple silicon not yet built. Hardware: 2 CPU cores, 4 GB RAM for
  Docker (8 GB recommended), 5 GB free disk for the first build. Windows notes: `.wslconfig` memory and line endings.
- `.gitattributes` keeps text files with LF line endings and marks images and databases as binary.

## 2026-12-22 (EASM banner and logo)

- New banner `EagleScope-EASM-Banner.jpeg` in the README (replaces `EagleScope-Banner.jpeg`).
- New header and sign-in logo `eaglescope-logo.png` (768 px, from the EASM logo), used on the sign-in box and
  the top of every page.
- README: disk space for the install (image about 1.9 GB, at least 5 GB free for the first build, data grows
  with scans).

## 2026-12-22 (verdicts from pasted output)

- **Recording a verdict (Pro, AI).** In the Validate finding tab, paste the output of one of the commands and
  choose the check. Preview what will be sent (host name, addresses and e-mail addresses redacted; output cut at
  4,000 characters), then send. The AI returns confirmed, not reproduced or inconclusive, with the reason and the
  line it relied on. Migration 044 (`check_verdicts`) keeps the verdict and a SHA-256 fingerprint of the output;
  **the pasted output itself is not stored**. Routes: `GET /api/score/<key>/verdicts`, `POST .../verdict/preview`,
  `POST .../verdict`. Audited as `score.ai.verdict`.

## 2026-12-22 (email records, Validate finding)

- **Email records (SPF, DKIM, DMARC).** New opt-in discovery step, part of **All-in**. Reads each typed domain's SPF
  and DMARC records and looks for DKIM under 23 common selectors. The lookups go to the domains' own name servers.
  Results are stored per run (migration 043, `domain_email_auth`), served by `GET /api/email-auth`, and shown as
  chips on each domain row in Asset Overview when grouping is on. The check does not change any score.
  Re-run the scan to see it; older runs have no result. A soft SPF (`~all`) is an information finding. The
  findings are plain text on each result and do not feed the score.
- **Validate finding (Pro, AI).** A new drawer tab between Overview and Why this score, shown only while the AI
  assistant is on. The explanation is asked only on request. The AI receives check names, points, the port, the
  status code, the response class and technology names, never the host, address, title or response content. The
  verification commands come from a fixed read-only list.

## 2026-12-22 (menu order, grouping by domain)

- The sidebar lists **Scanning** directly after Overview, above EASM.
- Asset Overview has a **Group by domain** switch. Each registrable domain is one row with its host count and worst
  risk; clicking it shows its hosts. Grouping loads up to 2,000 rows; the pager says so.

## 2026-12-22 (All-in scan level, first-seen dates, Since last scan fix)

- New scan level **All-in**: every source except brute force. It is Deep, plus the three discovery sources (Wayback Machine,
  cloud services from DNS records, names built from known ones). Standard, Thorough and Deep are unchanged.
- The DNS option is labelled "PASSIVE DNS only, opt-in".
- **Newly discovered** shows, for each name, the date and the scan it was first found in. The date is the scan's start time; the
  scan name is its label, or its run key when no label was given.
- **Since last scan** no longer fails with "fieldChanges is undefined". The Scan health group had no list of field changes.

## 2026-12-22 (three more discovery sources)

- New, opt-in discovery sources in the scan form, the command line and the preflight plan:
  - **Wayback Machine, old URLs.** Reads the URLs the Internet Archive stored under each typed domain.
    The archive receives the domain, so the plan says so. Only names under the domain that still
    resolve (an address or a CNAME) are probed.
  - **Cloud services from DNS records.** Reads TXT and MX records of the typed domains and reports the
    services they name (Microsoft 365, Google Workspace, Mailchimp and others). DNS only. The result is
    kept per domain in the scan record; no hosts are added.
  - **Names built from known ones.** Tries names such as `dev-api` and `api-old` under each typed domain,
    built from labels already known, at 25 queries a second, up to 2,000 names per domain. Active, like
    brute force: the plan lists it, wildcard zones are filtered out, and only names under the domain are kept.
- Brute force and the new permutations share one guessing routine, so both get the same wildcard handling.
- The collectors record shows whether each new source ran, and how many names it returned.

## 2026-12-22 (AdvancedScan sold on the website)

- AdvancedScan is sold on the website, not in the application. The **AdvancedScan** item under Security Scan
  is now an information page in both EagleScope Pro and EagleScope Trail. It explains the feature and links
  to eaglescope.io. It is not greyed out in the trial.
- Removed from the application: the AdvancedScan tick in agreements, in signing links and on the customer
  signing page; the AdvancedScan section on the Reports page; the AdvancedScan line in the licence features
  label and the trial text.
- The licence still lists `advancedscan` as a retired feature. Licences issued earlier keep working: the
  feature is accepted and ignored.
- The agreement wording no longer names AdvancedScan. Agreements already signed keep the text they were
  signed with.
- Migration 042 drops the AdvancedScan columns (`project_agreements.advancedscan_scope` and
  `agreement_drafts.advancedscan`). Before it ran, the operator removed all agreements on the LAN
  installation, after a backup; the removal is in the audit log. Scan history is kept, and its link to an
  agreement is cleared.

## 2026-12-21 (names) — earlier project name removed from the code

- Package metadata now points to the EagleScope Trail repository. The outbound User-Agent for cloud-range
  downloads is `eaglescope`.
- Code comments no longer name the earlier project. The logic is unchanged.
- **Docker project and data volume renamed** to `eaglescope` and `eaglescope_eaglescope-data`. The data was
  copied and checked file by file before the switch. The old volumes are kept until you remove them.
- The original-work credit stays in the README and in `THIRD-PARTY-NOTICES.md`, which the MIT licence requires.

## 2026-12-21 (wordmark) — the logo with its name is the main logo

- The logo with its name (`eaglescope-logo.png`) is the main logo at the top of every page and on the
  sign-in page. It has a dark background so it reads in light and dark themes. The icon (`eaglescope.png`)
  stays for the favicon, the sign page and the reports.
- The SBOM has its own section in the manual.

## 2026-12-21 (logos, SBOM, API reference) — fixes and documents

- **Logo.** `eaglescope.png` (the light-mode logo, favicon, sign page and report logo) is the new no-text
  logo, resized to 512 px. The dark-mode `eaglescope-black.jpg` is unchanged. The new logo with text is
  not placed yet.
- **API reference did not open.** The image did not contain `docs/api-intro.md`, so the server returned
  "no such document". The Dockerfile now copies it, and a test fails if any Docs file is left out.
- **SBOM.** `docs/sbom.cdx.json` (CycloneDX 1.5) lists 294 components of the full image, read from the running
  container by `tools/make_sbom.py`. The vendored browser libraries have no recorded version and are marked
  `unknown`. The file is part of EagleScope Pro only.
- **Data on encrypted volumes.** The manual (section 10) says the data can contain personal data and must be
  kept on an encrypted volume.
- **AdvancedScan text** in the sidebar and on the page is the agreed wording. Paragraphs are kept.

## 2026-12-21 (update) — Update Package: Trail to full version

- **New variant.** `tools/make_update.py` builds the Update Package: a zip of the full product as files, with
  SHA256SUMS, INSTALL.txt and REMOVE.txt. A Trail installation takes it by overwriting its files. The package
  keeps the Trail's Docker project name, so the data volume is unchanged.
- **Not signed yet.** SHA256SUMS detects damage, not tampering. Signed, per-customer delivery comes with the
  licence server.
- **Upgrade manual** has a section on the move from the trial to the full version.
- **Trail build** now gives the Trail the same compose naming function as the Update Package.

## 2026-12-21 (agreements and API) — terms by use, API reference

- **Agreement by use.** Using EagleScope means you automatically agree to our Terms of Service, Data
  Processing Agreement and Security Testing Agreement. The disclaimer, the manual (Docs and Verify sections),
  the README and the Data Security note say so. A project agreement in the app is still needed for each check.
  After pulling: nothing to do. The disclaimer text changed, but acceptance is per major version, so no one is
  asked again.
- **API reference in Docs.** The Docs page has an API reference. The introduction (`docs/api-intro.md`) explains
  sign-in, tokens and scopes, roles and errors. The route list is generated from the running app, so each
  edition shows its own routes. Routes without a docstring get a short description from their method and path.

## 2026-12-21 (latest) — Pro and Trail editions

- **Two editions.** EagleScope Pro is the full product. EagleScope Trail is the free trial: the same
  code, built without the licensed features. Trail has no scheduling, no Nuclei, no security scans, no
  management report, one apex domain, and a banner on every page. Its menu shows the Pro items greyed
  out. Settings says "Trail version: use EagleScope Pro for full features."
- **Where the Pro code lives.** The licensed features moved to `eaglescope/pro/` (Python) and
  `eaglescope/static/app/pro/` (browser), and the signing page moved to a Pro-only folder. Shared code
  asks `eaglescope/edition.py` or `static/app/edition.js` which edition is running, and never imports the
  Pro folders directly. The trial limits live in `eaglescope/entitlements.py` and are shared.
- **Routes.** The Pro API routes moved to `eaglescope/pro/routes.py` and register only in Pro. A new
  `GET /api/edition` says which edition runs, and it needs no sign-in.
- **Trail build.** `tools/make_trail.py` builds the Trail folder from Pro. It copies the shared files,
  leaves out every Pro-only path and every test marked `@pytest.mark.pro`, and checks the result.
- **Tests.** The Pro-only tests are marked `pro`. The edition tests check each build's rules: the Trail
  tests skip in Pro and the Pro tests skip in Trail.
- **Scanner location.** The scanner-location test now allows the Pro package, because QuickScan's
  scanners live there. The rule is unchanged: only scanner packages start scanners.
- **For upgrades.** Nothing to do for Pro. A Trail installation has no licence features, and a Pro
  installation with a licence keeps it.

## 2026-12-21 (later) — CI fix, logos in downloads, Data Security moved to the website, licence rules

- **CI.** The new disclaimer test imported the shared helpers as a package; CI does not run tests that way.
  It now imports them like the other tests. No behaviour change.
- **Logo in downloads.** The management report, the QuickScan report and the agreement document embed
  the logo (`eaglescope/logo.py`), so a file saved or downloaded on its own keeps it.
- **Data Security** is no longer in the app or the image. It is in `website/data-security.md`, for the
  website. The Docs page lists three documents.
- **Upgrade manual** starts with a full backup or snapshot of the machine. It also explains moving to
  another machine under the licence rules.
- **Contract text.** The default text for "all tests" now also covers vulnerability scans and one-time
  Nuclei tests, as specified. Agreements already signed keep the text they were signed with.
- **Disclaimer.** The Data Security sentence now points to our website, not to the application.
- **Licence rules** (documented; enforced by the licence service, not yet built): one licence is active on
  one installation at a time. After 14 days without contact the licence becomes stale and can be activated
  elsewhere. The licence provider can set a licence to stale by hand.
- **Code review.** A security scan found no new issues that need a change. The SQL warnings are false
  positives: every value is a bound parameter. A fingerprint hash is marked as non-security.

After pulling: nothing to do beyond the normal rebuild.

## 2026-12-21 — Disclaimer, Docs, EASM menu, Agreements wording and the signing-list fix

- **Disclaimer.** On the first start, and after a major upgrade, every signed-in user must accept
  the disclaimer ("I Agree & Continue"). The server refuses other requests until it is accepted,
  and records who accepted and when (migration 041). Version 1.0.0.
- **Docs.** A new Docs item (Overview section) shows the manual, the upgrade manual, Data Security
  and the changelog in the browser.
- **Upgrade manual and Data Security.** New documents in `docs/`. The Data Security note states the
  AI provider's terms, including that AI requests are processed outside Europe.
- **EASM section.** Asset Overview, Software and a new EASM Reports page (which now holds the
  management report). The Security Scan Reports item is renamed.
- **Agreements.** The two ways to make an agreement are separate blocks, titled "Create a Signing
  Link" and "Sign a new Agreement yourself (with explicit authorization)". The list refreshes by
  itself, so an agreement signed through a link appears without a reload.
- **Statements.** The link statement and the admin statement are separate. Each agreement stores
  the exact text its signer saw. The default "all tests" text is replaced.
- **Version.** `eaglescope/__init__.py` now matches `pyproject.toml` (1.0.0).
- **Dependency.** `Markdown` added, for the Docs page.

After pulling: run `docker compose up -d --build eaglescope`. Accept the disclaimer when it appears.

## 2026-12-20 — Management report, clearer dashboard charts, Devices-only fix

- **Management report.** A printable EASM status report (logo, charts, risk, exposure, devices,
  top hosts, themes, end-of-life software, finding age, change since the previous scan). Opened from
  the Reports page, or downloaded as HTML. Served by `GET /api/reports/management`. Data escaped.
- **Exposure against risk.** Bubbles sized on a log scale and capped; identical points fanned out;
  labels skip collisions and flip to the left at the edge; whole-number axis ticks.
- **Hosts by environment.** Labels fit their box with an ellipsis; boxes too small for a label show none.
- **Devices only.** Ticking it with no devices no longer hides the checkbox; it can be unticked again.
- **Median with no data** shows "no data yet" rather than "None days".

## 2026-12-18 — Run checks uses the agreement the admin chose

- Run checks picked the newest agreement in force, ignoring **Run under this one**. It now uses the
  agreement the server marks as running, so choosing an all-tests agreement widens what can run.

## 2026-12-19 — QuickScan (Security Scan)

- New sidebar group **Security Scan**: QuickScan (live) and AdvancedScan (placeholder).
- QuickScan runs Nmap (100 top ports, non-intrusive NSE scripts) and an OWASP ZAP baseline
  (short spider, passive checks) against one top domain, in the background. The report is
  JSON, named `<date>_<domain>_QuickScan.json`, and listed under Reports.
- Gate: an agreement in force that lists QuickScan, or, where agreements are not required,
  the person's confirmed authority. Operators and admins can start scans; viewers cannot.
- Agreements: signing now takes *QuickScan vulnerability scans* and *AdvancedScan vulnerability
  scans* ticks. Statement version 2 adds a paragraph about scans. Earlier agreements cover neither.
- QuickScan report as PDF: each report has a PDF button that opens a printable page with the logo,
  a summary, every finding explained and grouped, and the open ports. Saved with the browser's print dialog.
- QuickScan page: the Target and Recent scans cards now come before the dashboard charts.
- Scan profile "devices": wide, plus the TCP ports of SSH, Telnet, FTP, SMB, RDP, VNC, databases, PPTP,
  Winbox, Docker API and raw printing. `DEVICE_TCP_PORTS` in `scan/options.py`; a test checks that every
  TCP port named in `config/devices.yaml` is probed. UDP (SNMP, IPsec, OpenVPN) is marked `proto: udp` and
  is not probed: nmap's UDP scan needs raw-socket capability, which the container does not have.
- Devices. Every open host:port the port scan finds is kept per run (migration 040, `open_ports`),
  web or not. Before, only the HTTP-reachable ones were kept. Devices (Asset Overview → Devices)
  lists each host with its type, product, services and risk, with filters for type, product, port,
  text and non-web services. Types and port names come from `config/devices.yaml`. The Discovery Graph
  gets a *Devices only* filter and shows the device type in its details. Runs from before this change
  have no stored open ports and say so.
- Export and import of the whole installation (Settings → Data). The export is a zip with a manifest and
  SHA-256 for every file; the database is copied with SQLite's backup API. An import checks the format,
  every checksum and path, the database integrity and the version before it changes anything, saves the
  current data first, and rolls back if the swap fails. Needs the admin's password; refused while a scan
  runs. Tests in `tests/test_backup.py`.
- Settings is admin only: the server refuses `/api/settings`, `/api/license` and `/api/backup` to other
  roles, and the UI hides Settings from them. Their own password and tokens moved to My account.
- Fix: `cryptography` is now a declared dependency. The licence code imported it without declaring it, so
  the container returned 500 on the licence endpoint, and CI failed on the test matrix (only `.[dev]` is
  installed there).
- Development licence support: `EAGLESCOPE_LICENCE_PUBKEYS` (see the licence entry below).
- Licence and free trial. A signed licence token (Ed25519, checked offline against a public key in the
  code) unlocks Verify, QuickScan, AdvancedScan and scheduling. Without a valid licence the installation is
  on the trial: one apex domain, basic scans, no IP ranges, and scheduled scans are never run, enforced in
  the scheduler as well as the routes. Settings → Licence shows the status; an admin installs or removes a
  key. Migration 039 adds the token and installation id columns. The public key list is empty until the
  licence server exists, so nothing is licensed yet.
- Removed the in-app AdvancedScan billing (Mollie checkout, credit price, in-app terms, credit page and
  header badge). Billing moves to the website and licence server. Migration 039 drops the credit tables
  and clears any stored payment key.
- (Built, then removed in the same day.) AdvancedScan credits: a ledger (migration 038) with one balance per installation, purchases through
  Mollie's hosted checkout (cards, PayPal, iDEAL), a webhook that reads each payment back from Mollie,
  admin-set price and terms in Settings, admin grants, and a balance in the header. Scans will charge and
  refund through the ledger when AdvancedScan is built.
- QuickScan wording: the page and sidebar say what QuickScan adds on top of the regular scan.
- QuickScan dashboard: findings over time (stacked by risk, open ports as a line), exposure by
  target (treemap by open ports, coloured by worst alert) and scan coverage (every target against its
  last scan, never-scanned ones marked). Migration 037 stores each scan's summary on its record.
- QuickScan targets: the Domain dropdown lists top domains with their subdomains; a scan can aim at either.
- Reports moved to their own page under Security Scan, with QuickScan and AdvancedScan sections.
  Reports open in the browser or download; admins can remove one (audit-logged).
- Agreements moved to the Overview group, under Asset Overview. Shown only while agreements are required.
- Fix: the "Covered by agreement" line showed raw HTML text because two templates were joined with `+`.
- Signing links can offer QuickScan and AdvancedScan (migration 036). The admin ticks them on the
  draft; the customer sees them pre-ticked, may untick them, and can sign for scans alone.
  Previously only the admin's own direct signing had the scan ticks.
- One QuickScan at a time, installation-wide: a second start is refused with 409 (checked and
  inserted atomically), and a scan stuck over an hour is marked failed so it cannot block the rest.
- Image: Nmap, Java and ZAP 2.17.1 (digest-checked) added to the app stage.
- Migrations 034 (scan records) and 035 (agreement scan scopes).
- Tests: `tests/test_quickscan.py` (gate, parsers, report naming, ZAP driver against a fake API,
  job states), browser checks for the page and the agreement form.
- Not run against a real domain in development: the first live scan is the test that matters.

## 2026-12-19 — One layout

- The classic layout is removed, with its layout switch. The modern sidebar layout is the only
  layout. `main.js` sets its class on load; `layout.js` is deleted.
- The offline snapshot now bundles `modern.css`, so exported pages use the same layout.
- Tests: the layout-switch test is removed, the smoke suite no longer sets the old layout, and
  the screenshot test uses the one layout.
- Not removed: the rules for the old chrome (rail, sub-tabs) in `app.css`, where shared classes
  are used. They are now unused by the app and can be pruned in a follow-up.

## 2026-12-19 — Dashboard charts and new statistics

- **New charts on the executive page**: posture radar, finding flow (Sankey), finding
  age, scan health, host treemap, exposure-against-risk bubble, and port exposure.
  Rendered in `eaglescope/static/app/dashboard.js`; data from `GET /api/visuals`
  (`eaglescope/analytics/visuals.py`). Each has a data table.
- **Per-run metrics**: scan health (`scan_unanswered_pct`, `scan_unresolved_pct`,
  `scan_collectors_skipped`, `scan_incomplete`) and port exposure (`exposed_hosts` by
  port, top 15) are written with the other trend metrics. The Trends page gains a
  Scan health group.
- **Not built, on request**: certificate expiry buckets, a burn-down chart, and a
  heatmap.
- **Existing data**: run `eaglescope reindex` once to fill the new metrics for runs
  already ingested.

Tests: `tests/test_visuals.py` (figures reconcile with the stored findings and runs),
and a browser check in `tests/test_ui_smoke.py` that the dashboard draws.

## 2026-12-19 — Pentest report: fixes

Findings from `vulnerabilities.json` (five, all rated medium by the tester).

- **Login (vuln-0001).** Every failed sign-in gets the same message, including a locked account and a right
  password with a wrong code, so the reply no longer shows which names exist or which passwords are right.
  The audit log keeps the real reason. An address that makes 30 failed sign-ins in 15 minutes gets `429`.
  The lock itself is unchanged, and it is still a denial-of-service risk for a known name; see the manual.
- **Project scoping (vuln-0002).** A run named together with a project must belong to that project; the lookup
  returns nothing otherwise (`eaglescope/api/_db.py` `resolve_run`). `GET /api/schedules?project=` filters.
- **Bad numbers (vuln-0003).** Page, page size, limit, offset, run and filter values that are not whole
  numbers, or are out of range, return `400`, not `500`. Filters must be an object of finite values.
  Limits that were clamped before are still clamped.
- **AI status (vuln-0004).** `GET /api/verify/ai` gives non-admins only `enabled`. Admins still see the
  provider and model.
- **Sign-out (vuln-0005).** The sign-in gate sends the security token with its POSTs, so sign-out and the
  forced password change reach the server. A sign-out the server does not confirm is logged in the console.

Tests: `tests/test_pentest_fixes.py` (one test group per finding), `tests/test_ui_signout.py` (the real
sign-out in the browser; it fails on the old script). `tests/test_auth.py` now expects the generic message
for a locked account.

## 2026-12-18 — Documents brought up to date, comparison with the earlier version

- README: the page list follows the new layout (Overview, Findings, Scanning, Specific Testing (Nuclei), Settings).
  Verify describes the agreement choice and the signing page text. The origin section says that EagleScope is a
  port of the earlier version and lists what it adds to it.
- Manual: the screens section describes both layouts. The Summary is now Overview and Asset Overview. The Verify
  section no longer says the web screens are still to come. The paths to Scans & projects, Schedules and
  Disabled domains are corrected. The code map and the testing section name the new modules and browser tests.
- Briefing (`prompt.md`): the code map, the data model (new tables), the current state (search bars, the signing text,
  the chosen agreement, saved weights, the signing confirmation) and the Discovery Graph name. The test count is
  the last full run.
- Maintenance: the notification and product-watch location, and the browser test list.

## 2026-12-18 — Search bars regrouped

- The query bar is one labelled row: the field, **Apply** as the one filled action, and **Legend**. Views,
  Save view and the table tools (Hide filters, Columns, Remember columns, Export) are a second row, with the
  secondary buttons as quiet ghost buttons.
- The AI-Powered Search Bar is a tinted strip of its own, with its own **Ask** button in the AI accent.
- The new layout shows these; classic gets the same markup with basic spacing only.

## 2026-12-18 — Larger summary numbers in the new layout

- Headline figures on cards (for example the risk score on Overview) are 40px, up from 30px. Classic is unchanged.
- The screenshot test also captures the Overview page.

## 2026-12-18 — More room in the new layout

- Sidebar rows are 36px with 18px icons and 14px text. Cards have 18px padding. Table rows are 44px
  with 13.5px text, in the new layout only. Classic is unchanged.

## 2026-12-18 — Choose the agreement a project runs under

- An admin can pick which valid agreement a project runs under: **Run under this one** on an agreement in
  force today, and **Use automatic choice** to go back. The default is still the newest agreement in force.
  A chosen agreement that is revoked or ends is not used, and the newest valid one takes over.
  Stored in `project_active_agreement` (migration 033). Audited as `agreement.activate`.

## 2026-12-18 — Third review: weights shown at once, contract texts, Discovery Graph

- **Weights show at once.** The rules were cached for the life of the process, so a saved change did not
  appear until restart. The cache now follows the weights file's modification time.
- **Contract texts.** The signing page's wording above the choice is no longer fixed. Admins edit two texts in
  Settings → Signing page text (all tests, specific tests). Empty uses the default. Stored in
  `site_settings` (migration 032). The re-check techniques line now says what it is.
- **Discovery Graph.** "Connection-Graph" is renamed "Discovery Graph" in the UI, manual and README.
  Internal names are unchanged.
- **Signing test** now scrolls down before signing, so it checks the jump to the top.

## 2026-12-18 — Second review: weights saved to the data folder, signing address, all-tests links, map dragging

- **Weights save works in the container.** The config folder is not writable by the app's user, so the
  first version failed with a 500. Changes now go to `weights.yaml` in the data folder, and loading the rules
  applies them on top of `rules.yaml`, which is never written. Previous set: `weights.previous.yaml`.
- **Signing address:** a scheme (http or https) and a host. The port is always 8099 and cannot be typed; the
  server rejects any other port and stores `scheme://host:8099`.
- **All-tests links** show no choice on the signing page. The customer only types a name and agrees.
- **Signing page** scrolls to the top and shows the green confirmation (browser test added).
- **Connection map:** nodes can be dragged. A click after a drag does not select.
- **New layout:** a Settings link in the top bar; a Back link above the Settings title; the slogan sits on its
  own line under the name; the duplicate Settings heading is gone.
- **Manual:** Run checks (why Preview is required), what the Nuclei results mean, the signing address, the
  all-tests signing page, and where the weight changes are kept.

## 2026-12-18 — Review fixes: new layout is the default, menu, search bars, weights

- **New layout is the default.** Classic stays one click away (top bar, or `?layout=classic`). The saved
  choice moved to a new key (`eaglescope-layout-2`), so an old classic choice does not override the default.
- **New layout menu.** Overview (`#overview`) comes first, then Asset Overview (`#exec`), then Software.
  Scanning sits above the (renamed) Specific Testing (Nuclei) group. The header shows the slogan.
- **Settings has a Back button** in both layouts. It returns to the page you came from.
- **AI actions carry the AI mark** (two sparkles): Ask, Explain in plain words, Draft template, Save AI settings.
- **Search bars are named.** The filter bar is the "Query Bar"; the plain-words box is the "AI-Powered Search Bar".
- **Help popups open on the side that has room**, so they no longer run off the right edge.
- **Success messages are green** (schedule saved, template created or archived, user created, and others).
- **Login text** now says you have no MFA yet and that it will be set up in the next step.
- **Schedule saved** text now reads "Manage it any time from: Configuration → Scans & projects."
- **Schedule form:** the name box and the ports dropdown line up.
- **What was collected:** the "Suggested command" block is removed (it could not be run from the app).
- **Archived templates** can be restored, or removed if they are own templates nothing uses. Reviewed templates
  can be restored but not removed. New endpoint `POST /api/verify/templates/<id>/unarchive`.
- **Signing page:** each step starts at the top, and a green "Signed" confirmation shows after signing.
- **Newly discovered** rows say what they relate to: the in-scope host that served the certificate, or the
  in-scope names that resolve to the same address.
- **Connection map:** "Show all labels" option (off by default).
- **Weights are editable** by admins, at the bottom of How scoring works: each rule's points and each bucket's
  cap. The file is checked before it is saved, and the previous one is kept as `config/rules.yaml.previous`.
  New scans use the new weights; existing scores update with `eaglescope rescore`.
  Endpoints: `GET` and `PUT /api/scoring/weights`.
- **Not changed:** the Preview button on Run checks stays. It is the safety step that the run needs (the preview
  hash, and the typed count for large runs). The connection map is still not draggable.

## 2026-12-18 — New layout (preview), light and dark

- **Two layouts.** The top bar's **New layout** button switches to a sidebar layout grouped by question
  (Overview, Findings, Verify, Scanning), with a description per page and a **Go to a page** palette (⌘K).
  Classic stays the default. The choice is stored per browser; `?layout=classic|modern` overrides it for one load.
- **Nothing removed.** Every page the classic layout reaches is in the new one (14 tabs, Settings, and the
  Overview page the brand opens). The views are the same components.
- **Files.** `static/app/layout.js` (the switch), `static/app/modern.js` (the shell and palette),
  `static/css/modern.css` (scoped under `body.layout-modern`, so classic keeps its rules).
- **Narrow windows.** Under 880px the new layout's sidebar becomes a strip that scrolls sideways, so every page stays reachable (it was clipping after the first few).
- **Restore point.** Tag `ui-classic-2026-12-18` on commit 2272628, and a checksummed copy of the classic
  static folder in `Backups/eaglescope/ui-classic-2026-12-18`.

## 2026-12-18 — AI: choose the provider, local servers, questions and explanations

- **Provider choice.** Settings → AI assistant now offers Anthropic, OpenAI, **Ollama** and **OpenAI-compatible
  servers** (LM Studio, llama.cpp, vLLM). Local providers take a server address set by an admin (migration 031 adds
  `base_url`); cloud addresses stay fixed. The model list loads from the provider once a key or address is saved.
- **Ask the grid in plain words.** A box above the endpoint grid turns a question into a filter the grid applies, with
  an explanation and an Undo. The model's reply passes the grid's own filter and sort compilers; an unknown column is refused.
  Sends the question and the column catalogue only.
- **Explain a rule in plain words.** Each rule in Risk has **Explain in plain words**. It sends the rule's own static text
  only, never a host, URL, or finding.
- **One daily limit** (renamed from drafts per day) counts every AI call. A key is dropped when the provider changes
  without a new key. The compose file maps `host.docker.internal` for a local server on the host.

## 2026-12-18 — Keyed sources, wildcard handling for brute force

- **Keyed sources** through subfinder's own provider file: set `SUBFINDER_CONFIG` to `config/subfinder.yaml`
  (git-ignored, kept across rebuilds). EagleScope never reads the keys. Each keyed source gets the scan's domain names.
- **Brute force and wildcards.** Testing against a local wildcard zone showed dnsx does not filter wildcard
  answers in brute mode, even with `-wt`, and `-wd` returns nothing for the zone. EagleScope now probes three
  random labels per domain and drops guesses that resolve only to the wildcard's addresses. Guesses now run with
  `-json` so the addresses are available.

## 2026-12-18 — Hand-off, sources, screenshot gallery, rendered pages, new-host alerts, manual brute force

Six items from the article review, each in the manual.

- **Host lists in and out.** Export **Host list (.txt)** from the grid's Export menu (one host per line,
  each once, following the filter). `eaglescope query --format hosts` prints the same. `eaglescope scan -`
  reads targets from standard input.
- **Found by.** Each name records where it came from: the subfinder sources (subfinder now runs with
  `-oJ -cs`), `you entered`, neighbour reverse DNS, Shodan InternetDB, or `wordlist brute force`. A
  column in the grid, shown by default. Scans run before this change show nothing in it until re-scanned.
  Keyed sources: `SUBFINDER_CONFIG` (compose) points subfinder at `config/subfinder.yaml`, its own provider
  file, which is git-ignored and survives rebuilds. EagleScope never reads or stores the keys.
- **Screenshot gallery.** What to fix → **Screenshots**: start-page screenshots, riskiest first, with
  status, title and risk under each. Click a card for its drawer. `GET /api/gallery`.
- **Rendered pages (Deep).** The page after its JavaScript ran (httpx's headless body, from the same visit
  as the screenshot, no extra request) supplies the title where the first response had none, and technology
  found in it, tagged `rendered page`. A real title is never replaced. Only scans run after this change have it.
- **New-host alert.** Notifications can now fire on a name that no earlier scan of the project has seen
  (trigger `new_hosts`, on by default once a project's notifications are on, listing limit 20). Checked first:
  the existing triggers cover findings and score changes, not new names.
- **Manual brute force.** An opt-in step in the scan form and on the command line (`--brute-force WORDLIST`,
  `--brute-rate`). Off by default, never in a preset or a schedule. Guesses names only under the domains
  typed, at a bounded rate, from the operator's own wordlist. Wordlists are uploaded (operator or admin) or
  read from a file on the command line, cleaned and capped at 50,000 names. The browser never supplies a
  path. The preflight shows the extra DNS traffic. New API: `/api/wordlists`.

**After pulling:** no migration. Stored wordlists live in `data/wordlists/`. Existing runs have no Found-by
or rendered-page data until they are scanned again. The browser smoke test now also opens `#gallery`.
Tests: `tests/test_handoff.py`, `tests/test_gallery.py`, `tests/test_new_hosts.py`, `tests/test_bruteforce.py`.

## 2026-12-18 — Browser smoke test, section addresses, bulk disable, error panels

- **Drawer crash fixed.** The Overview tab's Disable button referred to an undefined `project`, so the
  endpoint drawer could not draw and could not be closed. Fixed; the Host row now also shows whether
  the host is disabled and offers Enable.
- **Browser smoke test in CI.** `tests/test_ui_smoke.py` opens every page, Overview view and drawer tab
  on a sample scan, and fails on page errors, error panels, stuck loading states, section addresses that
  do not open, and a drawer that does not close. The CI job `ui-parser` is now `browser`, and runs both
  browser tests with a no-skip check. The first version signed in with a bearer token, which shows the
  sign-in screen and passed on nothing; it now uses a session cookie, and was checked to fail on a broken drawer.
- **Section addresses.** Typing `#fix`, `#data`, `#changed`, `#verify`, `#schedules` or `#summary` opens that
  section's first sub-tab, and the address then shows the real tab. Before, it showed Overview.
- **Error panels.** The page body and each drawer tab sit in an error boundary (`static/app/boundary.js`).
  A panel that fails shows a message with Try again (and Close in the drawer); the rest of the app works.
- **No browser dialogs.** Disable and enable use an inline notice with **Undo** (`static/app/disable.js`).
  Disabling is reversible, so no confirmation is asked first.
- **Disabled domains in the results grid.** Rows on a disabled domain (or a subdomain of one) are dimmed and
  marked `disabled`. Tick rows, then **Disable domains** or **Enable domains** on the selection.
- **Bulk enable.** Configuration → Disabled domains: tick names, **Select all**, **Enable selected**, or
  **Enable all**. API: `POST /api/projects/<slug>/disabled/enable` (`values`; returns `enabled` and `missing`).
- **Discovered and the drawer** use the same shared disable functions as the grid.
- **Command-line scans obey disabled domains** when given `--project`: a disabled target is refused before
  anything is scanned, and discovered names are dropped. Without `--project`, nothing is disabled.
  Test: `test_the_command_line_scan_refuses_a_disabled_target_in_its_project`.
- **Checked:** disabled-domain and switch tests, including bulk enable (14 + 10 tests); the smoke test
  (9 tests) and a deliberately broken drawer, which it caught. Browser, against the scratch data: section
  addresses, Discovered disable and Undo, drawer disable and enable with no dialogs, grid bulk disable
  and enable, Configuration bulk enable, and Undo in the grid and on the Configuration card (each reversed the change).

## 2026-12-18 — Disable buttons, agreement switch

- **Disable buttons.** Each row of Newly discovered has a Disable button, and so does the endpoint drawer's
  host row. Both put the name on the project's disabled list, which covers its subdomains, after a confirm.
- **Agreement switch.** Settings → Agreements for Verify (Nuclei) checks. On (the default) keeps the
  agreement rules. Off: Verify and re-checks need no agreement, every active template can check every
  endpoint of the latest scan, and runs are recorded with no agreement. Disabled domains still apply.
  Migration 030: a column on site_settings, and the runs table rebuilt so the agreement can be empty.
  Existing runs and results are kept (tested). Admin only; audited as `agreement.switch`.
- **Checked:** the switch tests (default, off, on again, disabled domains, re-checks, runs with no
  agreement, admin only, audit, rebuild keeps data). Browser: the switch turns off and on, and the Run
  panel shows the no-agreement banner. Not checked in the browser: the Disable buttons, because the
  scratch project had no discovered names to click.

## 2026-12-18 — Disabled domains, scan import from files

- **Disabled domains.** Per project. A disabled domain covers its subdomains; an address covers itself.
  Nothing is sent to a disabled name: scans (typed targets are refused, discovered names are dropped
  before probing), schedules, re-checks and Nuclei runs. Enabling deletes the row. Migration 029.
  The Configuration → Scans page has a Disabled domains card; the API is under `/api/projects/<slug>/disabled`.
- **Scan import.** Import .txt, .csv or .xlsx into the scan target box. Read on the server with the standard
  library only (xlsx is XML in a zip); 5 MB and 5000 targets at most; the form reports skipped lines and
  disabled names.
- **Checked:** tests for matching, the scan refusal, the runner's drop of discovered names, the API, the
  file formats, bad workbooks, the Nuclei refusal, and the import route. Browser: the import fills the
  target box and reports skipped lines; Disable adds a row, Enable removes it. Scope picker and archive
  toggle were also checked in the browser. The full suite passes (938).
- **Test fix.** Tests that build agreements now use the UTC date, as the server does. The local date
  differed from the UTC date, so agreements looked out of force.

## 2026-12-17 — API: token scopes, run archive, Verify and agreements documented

- **Token scopes.** A token is created as Full (the owner's role, as before), Read only, Scan, or
  Verify. Narrow scopes never reach tokens, users, audit, settings, reset, notification targets,
  or agreement and signing-link writes. Refusals are audited. Migration 028.
- **Run archive.** `POST /api/runs/<id>/archive` and `/unarchive`. Archived runs are hidden from
  `GET /api/runs` (`?archived=1` shows all, `?archived=only` shows only archived) and are never
  "latest". They are kept. The Scans list has an Archive button and a "Show only archived" toggle.
- **Manual.** The API table now covers Verify, templates, agreements, signing links and
  notifications. The two-call Verify flow has an example.

**Checked:** tests for each scope's allowed and refused routes, the scope check for an unknown scope,
and archive (hidden, kept, not latest, reachable by id, restored). The full suite passes (925).
**Not checked in the browser:** the scope picker and the archive toggle.

## 2026-12-17 — Verify: remove templates, open-ended agreements, amendments keep terms, LAN links

- **Remove a template.** An own template that no agreement, draft, run or result uses is deleted
  (admin, with a confirmation). Otherwise, and for reviewed templates, archive only.
- **Amend keeps the terms.** An amendment is prefilled with the agreement's name, dates, scope and
  tests, and opens in the editor.
- **No end date.** An agreement can be valid until revoked. It is stored with the end date
  9999-12-31, so the date checks keep working, and it is exempt from the 365-day limit.
- **Address for signing links.** Settings → Address for signing links (migration 027). Links use it;
  when it is empty they use the address the admin is using. Plain http or https, host and port only.
- **Compose.** `EAGLESCOPE_BIND` (default 127.0.0.1) sets the address the web app listens on, so
  customers on the LAN can open links. It also exposes the admin sign-in on that address.

**Checked:** tests for removal (in use, unused, reviewed), open-ended agreements, amendment prefill,
the public address rules, and a link built from the public address. The full suite passes (919).
**Not checked in the browser:** the Remove button, the amendment form, and the address card.

## 2026-12-17 — Verify: all tests, amendments, signing links, select all, template name

- **Agreements: all current and future tests.** A flag on an agreement. It covers every active
  template at run time, so a template added later is covered too. Each one still passes the
  gate. Re-check techniques are still chosen separately.
- **Agreements: amend.** A new draft prefilled from a signed agreement. The signed one is not
  changed and stays in force until the amendment is signed.
- **Signing links.** An admin prepares the terms, makes a link and a password, and sends both.
  The customer opens `/sign/<token>`, enters the password, chooses **Allow all current and
  future tests** or **Specify tests**, types their name and clicks Agreed. Only the token's hash
  and a scrypt hash of the password are stored. Five wrong passwords lock the link, a link
  works once, and it expires. The signed agreement records the time, IP and browser.
- **Agreement document.** A printable page per agreement (Document).
- **Verify run.** **Select all** picks every endpoint in the list. An all-tests agreement uses
  every active template without any being ticked.
- **Templates.** The editor has a Name field, which changes the display name in the YAML. The id
  does not change, because agreements pin templates by id. Any change is a new version.
- **Migration 026** adds the agreement columns, `agreement_drafts` and `agreement_links`.

**Checked:** 22 new tests (drafts, links, password lockout, expiry, single use, offers,
amendments, the document's escaping, the public routes with no session, the all-tests run) and
one test that an all-tests run uses templates added later. The full suite passes. In the browser:
the customer's page (all-tests focused, specify hidden until chosen, Agreed off until a choice and
a name), and the admin's signing-link section. **Not checked:** the admin's Edit/Amend buttons
and the template Name field in the browser, the printed document, and a real customer on a
phone.

## 2026-12-17 — Plan: Verify with Nuclei (draft, nothing built)

**What:** `docs/verify-with-nuclei-plan.md` (new). A design for a per-host and multi-host
"Verify with Nuclei" option. It covers: removing the 25-endpoint re-check cap, a stored
agreement the server checks before every run, a template library (create, edit, delete,
import, export) behind a deny-by-default validation gate, results saved per host, and
phased delivery. It also records that active re-checks have no consent step today.

**Open decisions:** template source, host-count threshold, consent per run or per project,
consent for existing re-checks, who-agreed labelling, and whether a new run replaces an old result.

**Files:** `docs/verify-with-nuclei-plan.md`, `changes.md`. No code or behaviour changed.

## 2026-12-17 — Manual: adding and removing Nuclei templates; Shodan label

- The manual's Verify section now says how to add a template (own, zip, starter, curated) and
  how to remove one. Removal is archiving: there is no delete, and removing a config file or
  curated entry does not archive what is already stored.
- The scan option reads "Ask Shodan InternetDB about your addresses (PASSIVE, opt-in)".

## 2026-12-17 — Verify: nuclei v3 was refused as not installed

Checks refused to start with "nuclei is not installed on this server", although the
container ships nuclei. The check that confirms a binary is ProjectDiscovery's looked for
"Current Version" in its output; nuclei v3 prints "Nuclei Engine Version". The check now
accepts both. If a binary is refused, the message now says why, not that it is missing.

## 2026-12-17 — Verify: choose endpoints, copy reviewed templates to edit, optional AI drafting

- **Endpoints.** A run covers only the endpoints you tick. Nothing is selected by default,
  and there is no select-all. The old search-and-load-all is gone.
- **Templates.** Every active template has an action. Own templates are edited as before.
  Starter and curated templates show **Copy to edit**, which loads a copy under a new id,
  so the reviewed original is not changed. The copy needs its own agreement.
- **AI drafting (optional).** Settings → AI assistant sets a provider (Anthropic or OpenAI),
  a model, an API key and a daily limit. Verify → Templates → Draft with AI turns a
  description into a draft, which goes through the gate and is loaded into the editor.
  Nothing is saved or run until an admin saves it and starts checks. Drafts have their
  classification block removed, so they cannot name a CVE. Every provider call is counted
  against the daily limit.
- **Costs.** API credits, billed per use. A Claude.ai or ChatGPT subscription does not include
  API access.

**Checked:** 13 new tests for the AI settings, the key handling, the classification guard,
the gate on drafts, the daily limit, the audit log and the admin-only routes; the provider is
stubbed. In the browser: the endpoint list starts empty and counts picks, Copy to edit loads
`<id>-copy` with the notice, and the AI card renders. **Not checked:** a real draft against a
live provider, since that needs an API key and costs credits.

## 2026-12-17 — Notifications per project, in the web app

**What changed for you:**
- **Notifications are set per project**, on the project's Configuration page, under
  **Notifications for this project**. The installation-wide `config/notify.yaml` is gone.
- **Switch, triggers and channels** are all in the web app. Each trigger has its own
  threshold, and you can change any value. Nothing is sent until the project's switch is on.
- **Channels:** Slack, Microsoft Teams (Workflows webhook), Discord, Signal (through a
  signal-cli REST bridge), and a generic webhook. Email is not included yet.
- **Sent automatically** after each stored scan, from the web app, the command line, or an
  upload. The first scan of a project sends nothing. Each item goes to each channel once.
- **Test** sends one message to one channel, without using the ledger. **Preview** shows what
  the latest scan would send. **Recent sends** lists results, including failures and their reason.
- **Hide hostnames** per channel, in every format.

**Security:** a webhook address is stored in the database and shown only as its host. It is
never written to the audit log. Only admins can change channels; anyone signed in reads
settings. Addresses must use `https://` (plain `http://` only for loopback).

**Changed:** `watch --notify` is removed, because notifications now follow each project.
`notify --send` still works, and only sends when the project's switch is on. The doctor check
for the old file is removed.

**Checked:** 25 new tests (validation, masking, formats, redaction for every new kind, the
automatic send and its ledger, a failed send, and the routes including viewer and audit).
The browser check saved settings, added a channel, showed Test failing with the reason, and
previewed the real items. Migration 024 creates the two tables.

## 2026-12-17 — Login: first-login hint on the authenticator field

The sign-in form's authenticator field now says that a first-time user should not set
anything at this step, and that the MFA method is chosen on the next step.

## 2026-12-17 — Settings tab and admin recovery from the command line

**What changed for you:**
- **Settings is a tab in the top bar.** Your password and authenticator, API tokens,
  users and roles, and the audit log moved out of each project's Configuration page.
  They apply to the whole installation, so they now sit in one place.
- **Admin recovery is written down.** The manual has a "Recovering admin access" section:
  a table of what went wrong and the command for it, what happens after, and the rule that
  the last active admin cannot be disabled or demoted. The Settings page lists the same
  commands.

**Checked:** eight new tests run the real CLI against the real sign-in route: password
reset (the old session ends and the new password must be changed), authenticator reset,
unlock, create-admin when the only admin is lost (and a second run with the same name is
refused), role promotion, and the last-admin guard. In the browser, Settings shows the
account, token and user cards, and the Setup and Runs pages no longer show them.

**Fix:** the CLI test helper now gives the CLI the real config loader. Before, a test
that ran first left every later CLI call on that test's database, which hid the errors
until the run order changed.

## 2026-12-17 — Verify phase 4: findings from verify results

**What changed for you:**
- **A new rule, `KEV_VERIFIED`** (critical, confirmed, 25 points, in the known-exploitation
  bucket). A host where a check matched a template linked to a KEV CVE gets one finding,
  beside the version-based finding. It appears when the run finishes.
- **Scans see the same facts.** An ingest counts verified matches on each endpoint before
  scoring, so a verified finding stays open and keeps its acknowledgement through later scans.
- **Limit:** the endpoint's risk score counts the finding at the next scan, not at once.
- **Limit:** the library has no KEV-linked template yet, so no verified finding appears until
  one is curated or written with a `cve-id`.
- **Fix:** a starter template stored before body history existed had no text kept by hash;
  saving the library now keeps it.

**Checked:** 7 new tests on the facts, the findings, acknowledgement across a scan, a non-KEV
match creating nothing, and a failed refresh leaving the run's result intact. In the browser,
a verified finding appears on the Findings page as critical and confirmed.

## 2026-12-17 — Verify phase 3: the Verify section in the web app

**What changed for you:**
- **A Verify section** in the rail, with four tabs: run checks (agreement banner, endpoint
  search, template choice, limits, preview, start with typed confirmation above 500, live
  progress and cancel), history (runs, and each run's results filterable by host, template
  and result), agreements (list, and sign or revoke for admins), and templates (library, and
  for admins: edit own templates, archive, export a zip, import a zip).
- **The endpoint drawer's Technology tab** has a **Verified** section: each result with the
  run, who started it and the agreement.
- **Results now carry the run's details** (who started it, the agreement, the nuclei version)
  and can be filtered by template, status and host.
- **Fix:** the editor offered Edit on starter templates, which the server then refused. Edit is
  now offered only where a save would be accepted.

**Checked:** in a browser, against a fresh server: admin account and MFA enrolment, signing an
agreement, previewing and running checks (with a stand-in nuclei; the real binary was checked
at the API level), history and results, the templates screen, and the drawer's Verified
section. No JavaScript errors. 842 tests pass.

**Not checked in a browser:** the viewer's read-only screens, the cancel button, the typed
confirmation above 500 endpoints, and zip import through the file picker. They are covered by
the API tests.

## 2026-12-17 — Verify phase 2: template library

**What changed for you:**
- **Curated upstream templates.** Six reviewed-candidate upstream templates are copied into
  `config/verify_curated/` (MIT, with the licence). They are **not loaded until you review
  them**: fill in `reviewed_by` and `reviewed_on` in `config/verify_curated.yaml` and commit.
  Nothing from upstream runs until then.
- **Own templates.** Admins can save a template (text/yaml), read it, archive it, export a
  set as a zip with a manifest, and import a zip. Each file goes through the gate, and a
  refusal says which rule it broke. Editing creates a new hash; the old text stays stored
  under its hash.
- **Reserved ids.** An own template cannot take a starter or curated id.
- **Starter templates** are now stored as own, not curated.
- **Fix:** the gate counted request blocks, not paths. A block listing six paths passed the
  five-request limit. Each path now counts. Found while checking the upstream set.

**Not built yet:** the web template editor (phase 3, with the Verify tab) and unarchive.

**Checked:** the six upstream templates pass the gate and `nuclei -validate`. Against a local
server with files shaped like their paths, five matched with the real nuclei. `exposed-svn`
did not: the template needs a `text/plain` header, and the test server sent
`application/octet-stream`. Not confirmed against a real SVN server.

## 2026-12-17 — Verify phase 1 (agreements and runs) and QR codes for MFA

**What changed for you:**
- **MFA setup by QR code.** The enrolment screen now shows a QR code of the setup link,
  drawn on the server (Nayuki's qrcodegen, vendored, MIT). The setup key stays as a fallback.
  Checked in a browser: the rendered QR decodes to exactly the link the page shows.
- **Agreements.** An admin signs a project agreement (customer, scope, dates, templates and
  re-check techniques, each template pinned by hash), confirming a fresh authenticator code.
  Revocation stops runs at once. Re-checks now need an agreement that covers their techniques.
- **Verify runs (API only).** Preview, then run with the preview's hash. Nuclei runs in
  batches with fixed arguments, no shell, no update check, no callbacks. Results are stored
  per run, per endpoint and template, with secrets masked in evidence. A run above 500
  endpoints needs the count typed. Cancel and restart handling are in place.
- **Template gate** (`config/verify.yaml`): deny by default, with a refusal reason for each rule.
- **Starter templates**: three exposure checks, written here, to be reviewed.
- **nuclei** is an optional tool (doctor), pinned in the image at v3.11.1.

**Files:** `eaglescope/qr.py`, `eaglescope/vendor/qrcodegen.py`, `eaglescope/verify/`
(`gate.py`, `library.py`, `agreements.py`, `runner.py`), `config/verify.yaml`,
`config/verify_starter/`, `db/migrations/022_verify.sql`, `api/routes.py`, `accounts.py`
(`confirm_mfa`), `server.py` (startup sweep), `cli.py` (doctor), `scan/tools.py`,
`Dockerfile`, `static/app/auth.js`, `tests/test_verify.py`, `tests/test_auth.py`,
`tests/test_recheck.py` (signs an agreement), `tests/_auth_helpers.py` (`sign_agreement`).

**Checked:** 818 tests pass, 33 skipped (the real-nuclei test runs only with nuclei present;
it passed here against nuclei v3.11.1 and a local server that serves `/.git/config`).
Lint clean. The full run, cancel and recovery were tested with a stand-in nuclei that
records its arguments; the real binary was tested separately.

**Not built yet:** the template library import and curation (phase 2), the Verify screens
(phase 3), and findings from verified results (phase 4).

**Your live container:** the new migration adds tables only. Nothing is run against your
estate until you sign an agreement.

## 2026-12-17 — Named accounts, MFA and API tokens (Verify phase 0)

**What changed for you:** the shared access key no longer signs anyone in. Each person
has an account with a password and an authenticator code, and MFA is required for
every role. The setup key creates the first admin, then does nothing else. API access
uses tokens issued to named users. Roles: viewer reads, operator writes, admin manages
users and reads the audit log.

**Built:**
- `eaglescope/accounts.py` (new): scrypt passwords, RFC 6238 TOTP (checked against the
  RFC's vectors), recovery codes stored hashed and used once, lockout after five failures
  for 15 minutes, TOTP replay guard, sessions with 30-minute idle and 12-hour limits,
  tokens stored as hashes and capped at 365 days, audit log.
- `db/migrations/021_accounts.sql`: `users`, `sessions`, `api_tokens`, `audit_events`.
- `server.py`: the gate. Session cookies and API tokens are accepted; the key header is
  not. Browser writes need a CSRF token. Viewers cannot write. Admin-only paths are
  `/api/users` and `/api/audit`. A pending password change blocks everything but changing it.
- `api/routes.py`: status, setup, login, logout, password, users, tokens, audit. The
  `/api/auth/verify` and `/api/auth/rotate` routes are removed.
- `cli.py`: `eaglescope user` with create-admin, list, reset-mfa, reset-password, unlock,
  disable, enable and role. Each change is audited with source `cli`.
- Web: a sign-in screen, first-run setup, MFA enrolment with recovery codes, forced
  password change, and in Manage an account card, API tokens, a users card and the audit
  log (admins only). The "Regenerate key" button is removed.
- Tests: `tests/test_auth.py` rewritten (27 tests). Six other API test files now use a
  token from `tests/_auth_helpers.py` instead of the key header.

**Checked:** full suite passes, lint clean. In headless Chromium against a fresh data
folder: setup, first sign-in with enrolment, a wrong code refused on the page, token
creation shown once, the token used on the API without a browser session, sign-out and
sign-in again (9 and 3 checks). The Manage layout was checked in a screenshot.

**What you must do after the update:** the live container keeps its existing setup key
in `/data/auth.key`. Open the app, paste that key on the setup screen, create your admin
account, and set up an authenticator app. Anything that used the old key header needs a
token from your account (Manage → API tokens).

**Not built yet:** the Verify phases (agreements, templates, the Verify tab). Re-checks
are not yet inside a project agreement.

## 2026-12-17 — Verify plan: decisions A, B and C recorded

**What:** `docs/verify-with-nuclei-plan.md` now records the six answers. Curated template
subset; no host cap, with a typed count above 500; a standing agreement per project in
place of a per-run tick; re-checks unchanged; named users with MFA, the access key used
only for bootstrap; results kept beside each other. Accounts and MFA are a new first
phase, because the agreements need a named signer. Answers to A, B and C: the key is retired for
API clients too (named-user tokens); MFA is required for every role; re-checks are inside
the project agreement, so projects without a signed agreement will have re-checks refused.

**Files:** `docs/verify-with-nuclei-plan.md`, `changes.md`. No code changed.

## 2026-12-17 — Apache products: HTTP Server through its header, and aliases

**What:**
- Apache HTTP Server: no new probe. Its `Server: Apache/2.4.x` header already gives
  the version, named "Apache HTTP Server". `config/kev_products.yaml` now reaches the
  five httpd KEV entries listed as "HTTP Server" and CVE-2021-40438 listed as "Apache".
- Checked against real NVD ranges (7 Apache CVEs looked up): 2.4.49 and 2.4.50 are
  affected by the 2021 CVEs; 2.4.58 is still affected by CVE-2024-38474 and -38475
  (fixed in 2.4.60); 2.4.61 is clear.
- ActiveMQ, Solr, Airflow and Struts: no version on a page that is public without
  authentication, so no probe was added (reasons in the manual).

**Files:** `config/kev_products.yaml`, `tests/test_kev.py`, `manual.md`, `changes.md`.

**Checked:** 763 tests pass, 32 skipped as before, lint clean. The Apache ranges were
checked against NVD's real data on the scratch copy.

## 2026-12-17 — Next KEV group: Confluence and Jira

**What:**
- Two opt-in deep probes read the version from the login page's `ajs-version-number`
  meta tag: Confluence (`/login.action`) and Jira (`/login.jsp`).
- `config/kev_products.yaml` (new): names CISA writes differently from the detected
  name. Confluence has four names in KEV, and before this the detected "Confluence"
  reached only one of them. The matcher still matches exactly; the aliases list the
  names to match.
- Not added, with reasons (in the manual): Exchange and SharePoint header versions
  (SharePoint's is only a minimum; Exchange's build numbers do not yet match NVD's
  format), and Fortinet, VMware and Zimbra (no version without authentication).

**Files:** `config/deep_probes.yaml`, `config/kev_products.yaml` (new),
`intel/kev.py`, `ingest/pipeline.py`, `tests/test_kev.py`, `manual.md`, `changes.md`.

**Checked:** 762 tests pass, 32 skipped as before. Lint clean. The probes and the alias
were tested with sample pages through the real probe logic, not against a live
Confluence or Jira. Admins can hide the meta tag, and Jira 10.2+ is reported to, in
which case the match stays unknown.

**After pulling:** the matcher now reaches more Confluence CVEs, so rescore after
`kev sync`. The Confluence and Jira probes run only with the deep option.

## 2026-12-17 — Version detection for the KEV-listed products

**What:**
- Jenkins's version is read from its `X-Jenkins` header on every response (passive).
- Three deep probes (opt-in, active, one GET each): Grafana `/api/health`, Jenkins
  `/login`, and Tomcat's root page. Each reads a version the product serves on purpose.
- The KEV matcher now uses the endpoint's (product, version) component rows, the
  same rows as the product table, so passive and probed versions both decide a match.
  Before, it only read the record's own `tech` versions.
- Re-checks still do not re-score a scan (a version found after ingest changes
  findings at the next scan).

**Files:** `config/components.yaml`, `config/deep_probes.yaml`, `intel/kev.py`,
`ingest/pipeline.py`, `tests/test_kev.py`, `manual.md`, `changes.md`, `MAINTENANCE.md`.

**Checked:** 758 tests pass, 32 skipped as before. Lint clean. The three probes and
the Jenkins header were checked against a local server through the real fetch
function, and all three versions came back. The demo scan's bands did not change,
because its products have no versions in the scan.

**Not done:** version detection for the other KEV products. The KEV list covers
about 1,850 CVEs over hundreds of products; most of them have no cheap version
source, and each new probe is an extra request to every endpoint.

## 2026-12-17 — Version-range check for known-exploited products

**What:**
- `eaglescope kev ranges` looks up each KEV CVE in NVD's API and stores the
  vulnerable version ranges (migration 020). It resumes if stopped, and skips
  CVEs already stored unless `--refresh`. Without `NVD_API_KEY` it takes about
  3.5 hours; with a free NVD key about 20 minutes.
- At ingest, each KEV match is judged against the detected version: **affected**
  (inside a vulnerable range), **not affected** (outside the ranges, so the CVE is
  left out and counted in the summary), or **unknown** (no version, or NVD has no
  ranges for the product).
- New rule `KEV_AFFECTED` (20 points, critical, probable confidence) for affected
  matches. The product-only rules now count only unknown matches, with lower points:
  `KEV_RANSOMWARE` 14 (was 20) and `KEV_LISTED` 8 (was 14), both at lower severity.
- `kev status` reports how many KEV CVEs have ranges.

**Files:** `eaglescope/intel/kev.py`, `db/migrations/020_kev_ranges.sql` (new),
`cli.py`, `ingest/pipeline.py`, `scoring/rules.py`, `config/rules.yaml`,
`tests/test_kev.py`, `manual.md`, `changes.md`, `MAINTENANCE.md`, `prompt.md`.

**Checked:** 753 tests pass, 32 skipped as before. Lint clean. A trial against NVD
stored ranges for five CVEs. The full run was still in progress when this was
written, so the effect on scores is not yet measured.

**After pulling:** run `eaglescope kev sync`, then `eaglescope kev ranges`, then
`eaglescope rescore`. Until the ranges are loaded, every match is unknown and is
scored as product-only, as before.

## 2026-12-17 — CISA KEV: known-exploited products, and a fourth score bucket

**What:**
- `eaglescope kev sync` keeps a local copy of CISA's Known Exploited Vulnerabilities
  list (`--file` for hosts without internet). `kev status` shows what is loaded.
- At ingest, each endpoint's detected products are matched against the list by
  exact name. The finding names every matching CVE, newest first, and says the
  version was not checked. Matching is local; scans send nothing to CISA.
- Two rules, `KEV_RANSOMWARE` (20 points, critical) and `KEV_LISTED` (14 points,
  high), in the new `known_exploitation` bucket. They share the `vuln` family
  with the banner rule, so the two do not add together.
- **Recalibration:** the caps are now exposure 30, hygiene 25, sensitivity 25 and
  known exploitation 20 (total 100). The old exposure cap of 40 let a host at the
  cap hide a KEV match, so the bucket is separate. On the demo scan, critical went
  from 2 hosts to 3, and hosts with no KEV match lost up to 10 points.
- Storage: migration 019 adds `known_exploitation` to `endpoints` and
  `asset_scores`. The Highest-risk hosts table has a column for it.
- A run ingested while the list is not loaded carries a warning to run `kev sync`.

**Files:** `eaglescope/intel/kev.py` and `__init__.py` (new), `db/migrations/018_kev.sql`
and `019_known_exploitation.sql` (new), `ingest/pipeline.py`, `ingest/store.py`,
`api/routes.py`, `cli.py`, `scoring/rules.py`, `config/rules.yaml`,
`config/columns.yaml`, `static/app/views.js`, `static/app/history.js`,
`tests/test_kev.py` (new), `tests/test_scan_quality.py`, `manual.md`, `changes.md`,
`MAINTENANCE.md`, `prompt.md`, `README.md`.

**Checked:** 738 tests pass, 32 skipped as before. Lint clean. The real CISA feed
(1,850 CVEs) synced from the file and from CISA directly. On the demo scan, Jenkins,
Grafana, PHP and Apache HTTP Server match.

**After pulling:** the migrations run on start. Then run, in this order:
`eaglescope kev sync`, then `eaglescope rescore`. Until both run, the warning appears
and no KEV finding exists, and stored scores still use the old caps.

**Limitations:** no version checks (KEV has none); the list is not refreshed
automatically; a run does not record its catalogue version; `eaglescope validate`
does not load the list.

## 2026-12-17 — Preflight summary, boxes, colour and spacing

**What:**
- **Preflight summary** above Start. It is computed by `POST /api/scan/preview`
  from the same parser the scan uses, so it cannot disagree with the run. It
  lists the known hosts, addresses, ports, a floor on probes and the time at the
  rate limit, one line per step (marked as touching targets or not), third
  parties, and warnings. It sends nothing and creates nothing.
- **Chips and banners** are tinted, with no outline box. Banners have a coloured edge.
- **Cards** have a faint edge and a soft shadow, the same in both themes.
- **Colour:** one set of semantic colours per theme. The duplicate status names
  are aliases, so each colour is defined once. The light theme's colours are
  darker, so text on white keeps its contrast.
- **Spacing:** a six-step scale (`--space-1` to `--space-6`). The shell and
  components use it, and the common inline margins in the scripts now do too.

**Files:** `eaglescope/scan/plan.py` (new), `eaglescope/api/routes.py`,
`eaglescope/static/app/scan.js`, `eaglescope/static/app/store.js`,
`eaglescope/static/app/*.js` (spacing tokens), `eaglescope/static/css/tokens.css`,
`eaglescope/static/css/app.css`, `tests/test_scan_plan.py` (new), `manual.md`,
`changes.md`.

**Checked:** 716 tests pass, 32 skipped as before. Lint clean. The plan refuses an
empty request the way the scan does, and it makes no network calls (the tests
fail if it tries).

## 2026-12-17 — Scan levels, scan quality, scoring display, and layout

**What:**
- **Scan levels.** Standard, Thorough and Deep, as presets over the existing
  checkboxes. Each says what the targets receive and which third parties see
  the addresses. Standard is labelled as an active probe, not passive.
- **Scan quality card** on the Summary overview: five checks (endpoints answered,
  hostnames resolved, pages titled, software evidence, scan completed), each
  with its value, its threshold and why it matters.
- **Scoring display, checked and fixed.** Residual risk was shown higher-is-better
  beside host scores that were higher-is-worse. It now shows 100 minus the stored
  index, higher-is-worse. The host table shows exposure, hygiene and sensitivity,
  and each host's coverage, since skipped rules make a partly assessed host look
  safer. The stored index and posture alerts are unchanged.
- **Layout.** Sections in a left rail, the page's sub-tabs on top, a sticky table
  header, and the Export buttons in one menu. Narrow windows get one scrolling row.
- **The logo** returns to the Summary overview.

**Checked against the code, not assumed:** unknown data does lower a score's
protection check (a WAF that was never collected scores 0; a WAF known to be
absent scores 8). The scores are not blended into one: each endpoint already
keeps three buckets. The weights are not calibrated against outcomes, and nothing
in this change does that.

**Files:** `eaglescope/analytics/scan_quality.py` (new), `eaglescope/api/routes.py`,
`eaglescope/static/app/main.js`, `eaglescope/static/app/views.js`,
`eaglescope/static/app/scan.js`, `eaglescope/static/css/app.css`,
`tests/test_scan_quality.py` (new), `tests/test_ui_parser.py`, `manual.md`,
`README.md`, `prompt.md`, `changes.md`.

## 2026-12-17 — Eight improvements: coverage, background re-checks, scanner identity, suggestions, product watch, browser tests, clean deletes

**What:**
- **Coverage warning.** A `product:` search shows a banner when some endpoints in
  the run have no software evidence (older runs), and says a negated search
  (`product:!X`) includes them. The CLI prints the same count to stderr.
- **Matched software column.** While a `product:` filter is active, each matching
  endpoint shows the software row that matched, marked `· scan` or
  `· re-check <date>`.
- **Background re-checks.** `POST /api/endpoints/recheck` returns 202 with a job
  id. `GET /api/recheck/jobs/<id>` reports progress and results. The panel polls
  and shows `Checking… n of m`, and it can be closed while the job runs. A crashed
  job is reported as failed with the reason.
- **Scanner identity in `doctor`.** A binary is accepted only when `-version`
  prints "Current version" (ProjectDiscovery's banner). A look-alike, such as the
  Python httpx on `/usr/bin/httpx`, is reported as WRONG with the reason, and a
  scan refuses with that reason. `doctor` also lists every scanner and Chromium.
- **Autocomplete in the query bar.** Column names, the values the current result
  has for a column, and product names with endpoint counts. Arrow keys, Enter to
  take a suggestion, Escape to close.
- **Product watch alerts.** `triggers.product_watch` in `notify.yaml` lists
  endpoints that newly match a watched product since the previous run. It skips
  with a note when either run has no software evidence. Off until a watch is set.
- **Browser tests for the query bar.** `tests/test_ui_parser.py` runs the parser,
  suggestions and legend in headless Chromium. It skips with the reason when no
  browser is available. A CI job (`ui-parser`) installs Chromium and fails on skip.
- **Deleting a project removes its evidence folders**, both the runs' and the
  re-check screenshots. Reset-all clears them too. Before, only the database rows went.

**Files:** `eaglescope/query/products.py`, `eaglescope/query/versions.py`,
`eaglescope/api/routes.py`, `eaglescope/cli.py`, `eaglescope/scan/recheck.py`,
`eaglescope/scan/tools.py`, `eaglescope/scan/runner.py`,
`eaglescope/ingest/store.py`, `eaglescope/notify/alerts.py`,
`eaglescope/static/app/recheck.js`, `eaglescope/static/app/store.js`,
`eaglescope/static/app/views.js`, `eaglescope/static/app/suggest.js` (new),
`eaglescope/static/app/legend.js`, `eaglescope/static/css/app.css`,
`config/notify.yaml`, `.github/workflows/ci.yml`, `manual.md`, `README.md`,
`prompt.md`, `changes.md`, and tests: `test_products.py`, `test_recheck.py`,
`test_scan.py`, `test_tool_identity.py` (new), `test_product_watch.py` (new),
`test_ui_parser.py` (new), `test_project_cleanup.py` (new).

**Checked:** full suite 695 passed, 32 skipped (the skips were there before).
Ruff clean. The browser tests run 22 cases in Chromium here. Doctor on this host
flags `/usr/bin/httpx` as WRONG.

**After pulling:** rebuild the image, since the UI and the server both changed. No
migration. A re-check that was running when the server stopped is lost; its
observations already stored are kept.

## 2026-12-17 — Query legend, and two search-bar fixes

**What:**
- **Legend** button beside Apply on the endpoints view. It explains every way to
  search (free text, `column:value`, quotes, OR and AND rules, `!` and `-`
  negation, comparisons, yes/no flags, `product:`), with examples that click into
  the bar. Below it, each searchable column, grouped, with a filter box; a click
  starts a condition on that column.
- **Fix:** `-column:value` now leaves the value out. It was read as free text.
- **Fix:** `title:"sign in"` keeps the whole phrase. The closing quote used to be lost.
- **Fix:** the search box no longer shrinks to a sliver when the toolbar wraps.

**Files:** `eaglescope/static/app/legend.js` (new), `eaglescope/static/app/views.js`,
`eaglescope/static/app/lib.js`, `eaglescope/static/css/app.css`, `manual.md`,
`README.md`, `prompt.md`, `changes.md`.

**Checked:** in headless Chromium against the lab data: the legend opens with no
page errors, an example and a column chip each insert the right text, and the
parser gives the expected result for `-env:prod`, `env:!prod`, `-no_waf`,
`risk_score>=45`, `-product:PHP` and `title:"sign in"`. The JavaScript has no
automated test; the parser behaviour above is the check.

**After pulling:** reload the page. Rebuild the image to use it in the container.

## 2026-12-17 — Product and version query

**What:**
- `product:PHP>=7.4 product:PHP<8` finds endpoints by the software they run and
  the version. Works in the grid's search bar, `eaglescope query --filter`, and
  the API's `filters` (`"product": [...]`).
- Versions compare by number (7.10 is newer than 7.9), in SQL, via a version key
  function registered on every connection. Only the leading number counts.
- Several values for one product must hold on the same software row.
- Searches the scan's software bill and the fingerprint and deep results of
  re-checks. Names are canonical, so aliases match.
- Bad values are refused with a reason (API 400).

**Files:** `eaglescope/query/products.py` (new), `eaglescope/query/versions.py` (new),
`eaglescope/db/connection.py`, `eaglescope/query/filters.py`, `eaglescope/cli.py`,
`eaglescope/scan/recheck.py` (re-check names canonicalised), `eaglescope/static/app/lib.js`,
`tests/test_products.py` (new, 23 tests), `manual.md`, `README.md`, `prompt.md`, `changes.md`.

**Limits:** the re-check's date is not shown on a product match yet. Versions with
more than four numeric parts are compared on the first four. Pre-release tags
are ignored (5.8-rc1 is 5.8).

**After pulling:** no migration. Reload the page. Rebuild the image to use it in the container.

## 2026-12-17 — Technical re-check of known endpoints, one or many

**What:**
- **Re-check** asks more of endpoints the scan has already found: the
  fingerprint again, the certificate, DNS and reverse DNS, Shodan InternetDB,
  published version files, and a start-page screenshot. Pick the techniques.
- **One host or many.** Tick rows in the endpoint grid (select all on a page is
  supported), then **Re-check…**. The Technology tab has the same panel for one
  endpoint.
- **Nothing new is discovered.** A re-check creates no run and no endpoints, so
  the estate totals, the scale check and "what changed" are unaffected.
- **One observation per endpoint and technique.** A new check replaces the old
  one. Stored in `endpoint_checks` (migration 017). The drawer shows each result
  with its time.
- **Defaults.** DNS is on. Fingerprint, certificate, deep fingerprint,
  screenshot and Shodan are off. The active ones send requests to the target,
  and Shodan sends the address to Shodan.
- Routes: `GET /api/recheck/techniques`, `POST /api/endpoints/recheck`,
  `GET /api/recheck/screenshot`.

**Why:** A scan answers "what is out there". A re-check answers "what is this
one host running now", without repeating the whole scan.

**Files:** `eaglescope/scan/recheck.py` (new), `eaglescope/db/migrations/017_endpoint_checks.sql`
(new), `eaglescope/api/routes.py`, `eaglescope/static/app/{recheck,grid,views,drawer,store}.js`,
`tests/test_recheck.py` (new, 18 tests), `manual.md`, `README.md`, `prompt.md`,
`MAINTENANCE.md`, `changes.md`.

**Limits:** a request runs inline and returns when every check is done, so 25
endpoints with several active techniques can take minutes. Deleting a project
does not remove its re-check screenshots.

**After pulling:** the migration applies on start. No rebuild is needed for the
Python change, but the UI files changed, so reload the page.

## 2026-12-17 — Evidence per endpoint: software bill, fingerprints, screenshots

**What:**
- **Software bill** per endpoint. Every product once, with its version and the
  sources that named it (httpx tech, response headers, cookies, HTML generator,
  script names, and the opt-in probes). Duplicates merge through aliases in
  `config/components.yaml`. Table `endpoint_components` (migration 016).
- **Passive evidence (always on).** httpx now keeps each raw response (`-sr`).
  The scan reads the headers, Set-Cookie names and HTML start, then deletes the
  raw response. No extra requests.
- **Favicon hash and URL** stored and shown (httpx `-favicon`). The spreadsheet
  guard on negative hashes is stripped.
- **JARM** shown on the Technology tab. Favicon and JARM also show how many other
  endpoints in the run share them.
- **Deep fingerprint (ACTIVE, opt-in).** A few GETs for published files
  (package.json, composer.json, WordPress readme, Drupal and Joomla version
  files), rate-limited, no redirects, at most 500 endpoints.
- **Screenshots (ACTIVE, opt-in).** httpx drives Chromium for a viewport image of
  each start page. Stored under `data/evidence/<run>/screenshot/` and served by
  `GET /api/evidence/screenshot`, which stays inside the run folder. Deleting a
  run deletes its evidence.
- Scan page: two new checkboxes, both off by default, each with a plain warning
  about active traffic. The CLI gains `--deep-fingerprint` and `--screenshots`.
- Dockerfile: installs Chromium (`WITH_BROWSER=1` by default, set `0` for a
  smaller image). Fetches the httpx model at build time, so a scan no longer
  downloads it from huggingface.co.

**Why:** Passive evidence answers "what runs here" from responses already
received. The active options are for when the operator accepts the extra traffic.

**Files:** `eaglescope/scan/evidence.py`, `eaglescope/scan/deep.py` (new),
`eaglescope/ingest/components.py` (new), `config/components.yaml` (new),
`config/deep_probes.yaml` (new), `eaglescope/scan/runner.py`,
`eaglescope/scan/options.py`, `eaglescope/scan/executor.py`,
`eaglescope/scan/tools.py`, `eaglescope/ingest/{pipeline,loader,store,correlate}.py`,
`eaglescope/db/migrations/016_evidence.sql` (new), `eaglescope/api/routes.py`,
`eaglescope/config.py`, `eaglescope/cli.py`, `eaglescope/static/app/{drawer,store,scan}.js`,
`Dockerfile`, `tests/test_evidence.py` and `tests/test_evidence_api.py` (new),
`manual.md`, `README.md`, `prompt.md`, `MAINTENANCE.md`, `changes.md`.

**After pulling:** rebuild the container (`docker compose up --build`). The
image gets larger because of Chromium, and the first build takes longer
because the httpx model is fetched into it. Runs scanned before this change show
no software bill and no screenshots.

## 2026-12-17 — Passive discovery: neighbour reverse DNS and Shodan InternetDB

**What:**
- **Neighbour reverse DNS** (on by default). For each /24 that holds a known
  address, the other addresses get a DNS (PTR) query. Nothing is sent to them.
  Only names under the scan's own domains are probed. Other names are recorded
  on the IP row and never treated as yours. Capped at 4096 queries per scan.
- **Shodan InternetDB** (opt-in, off by default, with a warning on the scan
  page). Looks up only your own addresses, not neighbours, capped at 500. Open
  ports, hostnames and CVEs come back. In-scope hostnames are probed. The
  scan's addresses are sent to Shodan when it is on.
- **No duplicate data.** Discovered names join the same target set, so a name
  found twice is probed once. The DNS table de-duplicates on name, type and
  value. One IP row per address, with `discovered_via` listing its sources
  (for example `dnsx+neighbour_ptr`).
- The CLI gains `--no-neighbour-ptr` and `--shodan-internetdb`.
- subfinder was checked inside the container. It runs with no API keys and
  returns results from the free passive sources. Keys would add more sources.

**Why:** Forgotten endpoints sit next to known ones. The neighbour sweep finds
them using DNS alone. Shodan adds what has already been seen about your
addresses, at the cost of sending those addresses to a third party, so it is
opt-in.

**Files:** `eaglescope/scan/discovery.py` (new), `eaglescope/scan/runner.py`,
`eaglescope/scan/options.py`, `eaglescope/ingest/correlate.py`,
`eaglescope/static/app/scan.js`, `eaglescope/cli.py`, `tests/test_discovery.py`
(new), `manual.md`, `README.md`, `prompt.md`, `changes.md`.

**After pulling:** rebuild the container (`docker compose up --build`). The
new code runs inside the image. Neighbour and Shodan results show in the
progress log and on the IP rows. They do not have their own screen yet.

## 2026-12-17 — Documentation set, credit for the earlier work

**What:**
- README credits the earlier open-source work as the origin of EagleScope. The
  install command now clones the new repository. The Summary and scan sections
  describe the Connection-Graph and the port choice. The exporting section no
  longer says there is no upload path; uploads exist.
- New `manual.md`: how the tool works, for users and maintainers.
- New `prompt.md`: a self-contained brief for other AI assistants, so they can
  make a change without reading every file.
- `MAINTENANCE.md` gains a section on keeping the five documents current.
- Standing rule: `README.md`, `MAINTENANCE.md`, `changes.md`, `manual.md` and
  `prompt.md` are updated with every change that needs it.

**Files:** `README.md`, `manual.md` (new), `prompt.md` (new), `MAINTENANCE.md`, `changes.md`.

**After pulling:** nothing to rebuild for this entry.

## 2026-12-15 — Connection-Graph

**What:** A new **Connection-Graph** chip in the Summary row (after Cloud). It
draws the estate as one map:
- **Hosts** (circles), coloured by their worst finding; grey for names that are
  only seen as a CNAME target.
- **IP addresses** (squares), with their reverse-DNS name.
- **Certificates** (triangles), shown only when two or more hosts present them.
- **Edges:** resolves-to, CNAME, reverse DNS, and shares-certificate.

Click a node to see its connections; its neighbours stay highlighted. Use the
size selector to choose 150–1000 nodes. Past the limit, the map keeps the
in-scope hosts with the highest risk and says how many it left out.

**Data:** built only from what a scan already stored (endpoints, IP addresses,
certificates). Drawing the map sends no traffic. Its DNS and certificate parts
fill in only when the scan ran the DNS and TLS steps.

**Files:** `eaglescope/api/routes.py` (`GET /api/graph/map`),
`eaglescope/static/app/connections.js` (new), `eaglescope/static/app/exec.js`,
`eaglescope/static/app/store.js`, `tests/test_graph_map.py` (new).

**After pulling:** Rebuild the container. No database migration is needed.

## 2026-12-15 — See what a running scan is sending

**What:** The scan progress panel now has a **What the scan is sending** box:
- **Port scan (naabu):** the number of ports it checks and the list itself, the
  number of hosts, the open ports found so far (for example `443 (12), 8443 (2)`),
  and the command it runs.
- **Web probe (httpx):** the number of hosts or host:port pairs, the ports it
  requests, or "only the host:port pairs naabu found open", and its command.

File paths are shortened in the command display, and long port lists are
summarised. The commands that actually run are unchanged.

**Why:** The scan ran with no way to see which ports were being checked, or
which were open.

**Files:** `eaglescope/scan/runner.py` (records activity), `eaglescope/static/app/scan.js`
(the panel), `tests/test_scan.py` (fake naabu/httpx binaries check that the custom
ports reach the tools).

**After pulling:** Rebuild the container.

## 2026-12-15 — Custom port lists

**What:** The scan form and the schedule form offer a **Custom port list…**
option next to the named profiles. Choose it, then type ports separated by
commas or spaces, with ranges such as `8000-8100`. A live hint shows how many
ports the list contains, and invalid input is flagged before you can start the
scan.

**Why:** The three named profiles (Standard web, Common, Wide) don't cover every
estate. Sometimes you know the exact ports you want to check.

**Details:**
- Limits: each port must be 1–65535, and a list may hold at most 500 ports. The
  limit keeps a pasted range from turning into a 65,535-port scan.
- Schedules store the expanded list (for example `custom:80,81,8443`), so a
  saved schedule keeps scanning exactly the ports it was saved with.
- The schedule form now loads its port choices from the same catalogue as the
  scan form. Previously it had its own hard-coded list.

**Files:** `eaglescope/scan/options.py`, `eaglescope/scan/runner.py`,
`eaglescope/api/routes.py`, `eaglescope/static/app/ports.js` (new),
`eaglescope/static/app/scan.js`, `eaglescope/static/app/schedule.js`,
`tests/test_scan.py`.

**After pulling:** Rebuild the container (`docker compose up --build`). No
database migration is needed.

## 2026-12-15 — Dark mode

**What:**
- The theme follows your operating system's light or dark setting until you
  choose one. Your choice is then remembered in the browser.
- The access-key screen has a theme toggle, so you can switch before logging in.
- The black EagleScope logo blends into the dark topbar, instead of showing as
  a black square.
- Subtle text (hints, disabled labels) is lighter in dark mode, so it is easier
  to read.

**Files:** `eaglescope/static/app/theme.js` (new), `eaglescope/static/app/main.js`,
`eaglescope/static/app/auth.js`, `eaglescope/static/css/app.css`,
`eaglescope/static/css/tokens.css`.

**After pulling:** Rebuild the container.

## 2026-12-15 — Fix: white page after the logo change

**What:** The new logo markup used two `<img>` tags without self-closing
slashes. The template engine parsed them incorrectly, and the app stopped
rendering after the access-key screen.

**Fix:** The image tags are self-closing, and the two logo variants are wrapped
in one element.

**Files:** `eaglescope/static/app/auth.js`, `eaglescope/static/app/main.js`.

## 2026-12-15 — Maintenance procedure document

**What:** Added `MAINTENANCE.md`, which describes how to refresh the detection
catalogue. It fixes the test `test_the_refresh_procedure_is_written_down`, which
was failing because the file did not exist. The config comments now point to it.

**Files:** `MAINTENANCE.md` (new), `config/catalogue.yaml`,
`config/fingerprints.yaml`.

## 2026-12-15 — Rename to EagleScope

**What:** The tool is renamed throughout:
- Python package `<earlier name>/` is now `eaglescope/`.
- Command: the earlier command is now `eaglescope`.
- Environment variables: the earlier prefix is now `EAGLESCOPE_*`.
- Database file: the earlier name is now `eaglescope.sqlite`.
- Docker image, service, user, and volume names.
- UI text, page titles, and the browser storage keys.
- EagleScope logo added to the topbar, the access-key screen, and the favicon.

**Left unchanged on purpose:** the upstream GitHub URLs, the copyright holder
in `LICENSE`, and the references to the separate earlier project.

**After pulling:** Your existing data was in the old data volume. It
will not show up under the new `eaglescope-data` volume unless you copy it over.
The new volume also generates a new access key on first start.
