// Running a scan from the browser.
//
// This is the only screen that causes outbound traffic, so it is built to make
// that obvious rather than convenient:
//
// * an authorisation checkbox that must be ticked, every time
// * choices rather than a flag box — a free-text httpx argument field would be
//   command injection with extra steps, so the server only accepts named options
// * a pause once the host count is known, because a number typed before you know
//   the size of an estate is not informed consent
// * a cancel button that actually stops the workers
//
// If the tools are not installed the panel says so and points at Docker, rather
// than offering a button that fails.

import { h } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import htm from 'htm';
import { SNAP, store } from './store.js';
import { CardTitle, Help } from './help.js';
import { num, scopeKeyFor, loadPersistedScope, savePersistedScope } from './lib.js';
import { takePendingScanTargets } from './discovered.js';
import { edition } from './edition.js';
import { PortPicker, portSelectionError } from './ports.js';
import { BruteForcePanel } from './brute.js';

const html = htm.bind(h);

const ACTIVE = ['running', 'ingesting', 'awaiting_approval', 'resolving_targets',
  'port_scanning', 'correlating'];

// Rough, client-side only — real validation is `classify_target()` on the
// server (eaglescope/scan/options.py), which is what actually decides. This
// just previews the split before the user submits.
/** What the scan will do, shown before Start. Built by the server from the same parser. */
export function PreflightPanel({ plan, error }) {
  if (error) return html`<div class="banner warn" style="margin-top:var(--space-3)">${error}</div>`;
  if (!plan) return html`<div class="subtle" style="margin-top:var(--space-3)">Working out the plan…</div>`;
  const { targets, ports, requests, steps, third_parties: thirdParties, level, warnings } = plan;
  const levelLabel = { standard: 'Standard', thorough: 'Thorough', deep: 'Deep' }[level] || level;
  return html`<section class="preflight" aria-label="Before you start" style="margin-top:var(--space-4)">
    <div class="preflight-head">
      <strong>Before you start</strong>
      <span class="chip" data-state=${level === 'deep' ? 'warn' : 'info'}>${levelLabel}</span>
    </div>
    <div class="preflight-stats">
      <div><span class="preflight-num">${targets.known_hosts}</span><span class="subtle">hosts known</span></div>
      <div><span class="preflight-num">${targets.domains}</span><span class="subtle">domains</span></div>
      <div><span class="preflight-num">${targets.addresses.toLocaleString()}</span><span class="subtle">addresses</span></div>
      <div><span class="preflight-num">${ports.count}</span><span class="subtle">ports each</span></div>
      <div><span class="preflight-num">${requests.probes.toLocaleString()}</span><span class="subtle">probes at least</span></div>
      <div><span class="preflight-num">~${requests.estimated_minutes_at_rate ?? '?'}</span><span class="subtle">minutes at ${requests.rate_limit_per_second}/s</span></div>
    </div>
    <ol class="preflight-steps">
      ${steps.map((st) => html`<li>
        <span class="chip" data-state=${st.touches_targets ? 'warn' : 'good'}>
          ${st.touches_targets ? 'contacts targets' : 'no target contact'}</span>
        <div><strong>${st.name}.</strong> <span class="subtle">${st.detail}</span>
          ${st.third_party ? html`<div class="preflight-third">Third party: ${st.third_party}</div>` : null}</div>
      </li>`)}
    </ol>
    ${warnings.map((w) => html`<div class="banner warn" style="margin-top:var(--space-2)">${w}</div>`)}
    ${thirdParties.length === 0 ? html`<div class="subtle" style="margin-top:6px">
      No third party sees your addresses at this level.</div>` : null}
  </section>`;
}

/**
 * What a scan sends, as three presets. Each one is a fixed set of the checkboxes
 * below it, so choosing one changes nothing the user could not change by hand.
 * Standard still makes one ordinary web request per endpoint: that is the probe,
 * and it is active. "Passive" would be misleading for any scan of web servers.
 */
export const SCAN_PRESETS = [
  {
    id: 'standard', label: 'Standard',
    summary: 'One ordinary web request and one TLS handshake per endpoint. Nothing else.',
    values: { shodanInternetdb: false, deepFingerprint: false, screenshots: false,
      wayback: false, saasDns: false, permutations: false, emailAuth: false },
    targets: 'One web request and one TLS handshake per endpoint.',
    thirdParty: 'None.',
  },
  {
    id: 'thorough', label: 'Thorough',
    summary: 'Standard, plus a lookup of what Shodan has already recorded about your addresses.',
    values: { shodanInternetdb: true, deepFingerprint: false, screenshots: false,
      wayback: false, saasDns: false, permutations: false, emailAuth: false },
    targets: 'The same as Standard. The targets get no extra requests.',
    thirdParty: 'Your addresses are sent to Shodan (internetdb.shodan.io).',
  },
  {
    id: 'deep', label: 'Deep',
    summary: 'Thorough, plus published version files and a screenshot of each live page.',
    values: { shodanInternetdb: true, deepFingerprint: true, screenshots: true,
      wayback: false, saasDns: false, permutations: false, emailAuth: false },
    targets: 'A few GET requests per live endpoint for version files, and one headless browser visit each.',
    thirdParty: 'Shodan, as in Thorough. Scripts on the pages load from their own servers.',
  },
  {
    id: 'all-in', label: 'All-in',
    summary: 'Every source except brute force: Deep, plus Wayback, cloud services from DNS, email records and name permutations.',
    values: { shodanInternetdb: true, deepFingerprint: true, screenshots: true,
      wayback: true, saasDns: true, permutations: true, emailAuth: true },
    targets: 'Deep, plus DNS queries to your domains\' name servers for email records and up to 2,000 built names per domain (dev-api, api-old). Brute force is never included.',
    thirdParty: 'Shodan, the Internet Archive (Wayback) and the scripts on the pages. Cloud services are read from DNS only.',
  },
];

const PRESET_KEYS = ['shodanInternetdb', 'deepFingerprint', 'screenshots', 'wayback', 'saasDns', 'permutations', 'emailAuth'];

export function presetFor(values) {
  return SCAN_PRESETS.find((p) => PRESET_KEYS.every((k) => Boolean(p.values[k]) === Boolean(values[k])))
    || null;
}

function ScanPresets({ shodanInternetdb, deepFingerprint, screenshots, wayback, saasDns, permutations, emailAuth, onChoose }) {
  const current = presetFor({ shodanInternetdb, deepFingerprint, screenshots, wayback, saasDns, permutations, emailAuth });
  return html`<div style="margin-top:var(--space-3)">
    <div class="subtle" style="margin-bottom:6px">How much to ask of the targets</div>
    <div role="radiogroup" aria-label="Scan level" style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:var(--space-2)">
      ${SCAN_PRESETS.map((p) => html`<button type="button" role="radio"
        aria-checked=${current && current.id === p.id}
        class="preset ${current && current.id === p.id ? 'on' : ''}"
        onClick=${() => onChoose(p.values)}>
        <strong>${p.label}</strong>
        <span class="subtle" style="display:block;font-size:12px;margin-top:2px">${p.summary}</span>
      </button>`)}
    </div>
    <div class="banner ${current && (current.id === 'deep' || current.id === 'all-in') ? 'warn' : 'info'}" style="margin-top:var(--space-2)">
      ${current ? html`
        <div><strong>${current.label}:</strong> ${current.targets}</div>
        <div><strong>Third parties:</strong> ${current.thirdParty}</div>`
        : html`<div><strong>Custom:</strong> the checkboxes below differ from every preset.</div>`}
    </div>
  </div>`;
}

function classifyPreview(text) {
  const entries = text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  let domains = 0, ips = 0, cidrs = 0, unknown = 0;
  for (const entry of entries) {
    const bare = entry.replace(/^[a-z]+:\/\//i, '').split('/');
    const host = bare[0];
    const hasSlashSuffix = entry.includes('/') && /^[0-9a-f:.]+\/\d{1,3}$/i.test(entry);
    if (hasSlashSuffix) cidrs++;
    else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || (host.includes(':') && /^[0-9a-f:]+$/i.test(host))) ips++;
    else if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(host)) domains++;
    else unknown++;
  }
  return { total: entries.length, domains, ips, cidrs, unknown };
}

export function ScanPanel({ project, onIngested, embedded }) {
  const [tools, setTools] = useState(null);
  const [targets, setTargets] = useState('');
  const [importNote, setImportNote] = useState(null);
  const [importError, setImportError] = useState(null);

  // Read a .txt, .csv or .xlsx of targets and add them to the box. Nothing is scanned.
  const importFile = async (file) => {
    if (!file) return;
    setImportError(null);
    setImportNote(null);
    try {
      const res = await store.scanImport(project, file);
      setTargets((prev) => {
        const have = new Set(prev.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean));
        const fresh = res.targets.filter((t) => !have.has(t));
        return [prev.trim(), ...fresh].filter(Boolean).join('\n');
      });
      setImportNote({ added: res.targets.length, skipped: res.skipped, disabled: res.disabled });
    } catch (e) {
      setImportError(e.message);
    }
  };
  const [profile, setProfile] = useState('');
  const [customPorts, setCustomPorts] = useState('');
  const [label, setLabel] = useState('');
  const [subfinder, setSubfinder] = useState(true);
  const [neighbourPtr, setNeighbourPtr] = useState(true);
  const [shodanInternetdb, setShodanInternetdb] = useState(false);
  // Passive discovery of names not listed (never in a preset, never on by default).
  const [wayback, setWayback] = useState(false);
  const [saasDns, setSaasDns] = useState(false);
  const [permutations, setPermutations] = useState(false);
  const [emailAuth, setEmailAuth] = useState(false);
  const [deepFingerprint, setDeepFingerprint] = useState(false);
  const [screenshots, setScreenshots] = useState(false);
  // Manual brute force: never in a preset, never on by default.
  const [bruteForce, setBruteForce] = useState(false);
  const [bruteWordlist, setBruteWordlist] = useState('');
  const [bruteRate, setBruteRate] = useState(50);
  const [authorised, setAuthorised] = useState(false);
  const [rateLimit, setRateLimit] = useState(60);
  const [advanced, setAdvanced] = useState(false);
  const [showSchedule, setShowSchedule] = useState(false);
  const [scheduled, setScheduled] = useState(false);
  const [job, setJob] = useState(null);
  const [error, setError] = useState('');
  const poll = useRef(null);
  const consumedPending = useRef(false);
  const [scopeKey, setScopeKey] = useState(null);

  useEffect(() => {
    if (SNAP) return;
    store.scanTools().then((info) => {
      setTools(info);
      if (info.options) {
        setProfile(info.options.default_profile);
      }
    }).catch((e) => setError(e.message));

    // A scan started before this page was loaded is still running on the server.
    // Finding it again matters: otherwise a reload looks like the scan vanished
    // and the natural response is to start a second one.
    store.scanList().then((list) => {
      const live = list.find((s) => ACTIVE.includes(s.state));
      if (live) setJob(live);
    }).catch(() => {});
  }, []);

  // Loads this project's remembered scope the moment it's chosen (including
  // on the very first render) rather than only at mount — `ScanPanel` is a
  // single long-lived instance reused across every project the picker above
  // it switches to, not remounted per project. The lookup is async (the key
  // is tied to this specific project row's `created_at`, not just its slug —
  // see `scopeKeyFor` in lib.js), so a project recreated after a database
  // wipe never inherits a previous cycle's memory.
  useEffect(() => {
    if (!project) { setScopeKey(null); return; }
    let cancelled = false;
    scopeKeyFor(project).then((key) => {
      if (cancelled) return;
      setScopeKey(key);
      setTargets(loadPersistedScope(key));

      // Names queued from the "Newly discovered" tab (v2) — added with
      // consent, one click at a time there, appended to the remembered
      // scope rather than replacing it. Only ever consumed once per visit
      // to this panel, same as before.
      if (!consumedPending.current) {
        consumedPending.current = true;
        const pending = takePendingScanTargets();
        if (pending.length) {
          setTargets((prev) => (prev ? `${prev}\n${pending.join('\n')}` : pending.join('\n')));
        }
      }
    });
    return () => { cancelled = true; };
  }, [project]);

  // Poll while anything is in flight, and stop as soon as it is not.
  useEffect(() => {
    if (!job || !ACTIVE.includes(job.state)) {
      if (poll.current) { clearInterval(poll.current); poll.current = null; }
      return undefined;
    }
    poll.current = setInterval(async () => {
      try {
        const next = await store.scanStatus(job.job_id);
        setJob(next);
        if (next.state === 'done') onIngested && onIngested(next);
      } catch (e) {
        setError(e.message);
        clearInterval(poll.current);
        poll.current = null;
      }
    }, 2000);
    return () => { if (poll.current) clearInterval(poll.current); };
  }, [job && job.job_id, job && job.state]);

  // The same body the Start button sends, so the preflight plan describes
  // exactly what that button will run.
  const scanBody = () => ({
    targets,
    profile,
    custom_ports: customPorts,
    subfinder,
    neighbour_ptr: neighbourPtr,
    shodan_internetdb: shodanInternetdb,
    wayback,
    saas_dns: saasDns,
    email_auth: emailAuth,
    permutations,
    deep_fingerprint: deepFingerprint,
    screenshots,
    brute_force: bruteForce,
    brute_wordlist: bruteForce ? bruteWordlist : '',
    brute_rate: Number(bruteRate),
    authorised,
    rate_limit: Number(rateLimit),
  });

  // Recomputed a moment after the form stops changing, not on every keystroke.
  const [plan, setPlan] = useState(null);
  const [planError, setPlanError] = useState('');
  const planKey = JSON.stringify(scanBody());
  useEffect(() => {
    if (!targets.trim() || !profile) { setPlan(null); setPlanError(''); return undefined; }
    const timer = setTimeout(() => {
      store.scanPreview(JSON.parse(planKey))
        .then((p) => { setPlan(p); setPlanError(''); })
        .catch((e) => { setPlan(null); setPlanError(e.message); });
    }, 400);
    return () => clearTimeout(timer);
  }, [planKey]);

  const start = async () => {
    setError('');
    try {
      const started = await store.scanStart({
        project,
        label: label || undefined,
        ...scanBody(),
      });
      setJob({ ...started, state: 'running', progress: {} });
      // Remembered only now — the scan was actually, deliberately started
      // with this scope, not merely typed and possibly abandoned.
      savePersistedScope(scopeKey || project, targets);
    } catch (e) {
      setError(e.message);
    }
  };

  if (SNAP) return null;

  if (tools && !tools.ready) {
    return html`<div class="card" style="margin-bottom:var(--space-4)">
      <${CardTitle} topic="scan.run">Run a scan<//>
      <div class="banner" style="margin-bottom:0">
        <span>▲</span><div>
          <strong>The scanners are not installed here.</strong>
          ${Object.values(tools.tools).filter((t) => !t.available).map((t) => html`
            <div style="margin-top:6px">
              <code>${t.name}</code> — ${t.purpose}<br/>
              <span class="subtle">${t.install_hint}</span>
            </div>`)}
          <div style="margin-top:var(--space-2)">The Docker image bundles both:${' '}
            <code>docker compose up</code>. Or upload a scan file below — the
            analysis is identical either way.</div>
        </div></div>
    </div>`;
  }

  const options = tools && tools.options;
  const busy = job && ACTIVE.includes(job.state);
  // Client-side preview only — classify_target() on the server is what
  // actually decides. Domain count drives the enumeration-time estimate,
  // same as before; ip/cidr counts are new (v2).
  const breakdown = classifyPreview(targets);
  const domainCount = breakdown.domains;
  const hasNonDomainTargets = breakdown.ips > 0 || breakdown.cidrs > 0;
  // A range's true size is not obvious from its prefix length — shown above
  // the authorisation checkbox so ticking it is informed consent, not a
  // guess. IPv4 only: a v6 range's address count is astronomical and not a
  // useful number to display even when calculable.
  const cidrAddressTotal = (() => {
    if (!breakdown.cidrs) return null;
    let total = 0;
    let matched = false;
    for (const entry of targets.split(/[\s,]+/).map((s) => s.trim())) {
      const m = entry.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
      if (m) { total += 2 ** (32 - Number(m[2])); matched = true; }
    }
    return matched ? total : null;
  })();

  // A few hundred domains is a long enumeration even in parallel. Saying so up
  // front is the difference between "still working" and "it has hung".
  const limits = (options && options.limits) || {};
  const estimate = (() => {
    if (!domainCount || !limits.seconds_per_domain) return '';
    const workers = Math.max(1, Math.min(limits.enumeration_workers || 1,
                                         domainCount));
    const seconds = Math.ceil(domainCount / workers) * limits.seconds_per_domain;
    if (seconds < 120) return '';
    const minutes = Math.round(seconds / 60);
    return minutes < 90
      ? `Finding subdomains will take roughly ${minutes} minutes.`
      : `Finding subdomains will take roughly ${Math.round(minutes / 60)} hours — `
        + 'it runs in the background and you can cancel at any point.';
  })();
  // tlsx (one TLS handshake per host) and dnsx/mapcidr run on every scan now
  // — worth a word, not a precise number, since the actual duration depends
  // entirely on how many hosts end up probed.
  const correlateEstimate = domainCount || hasNonDomainTargets
    ? 'DNS, network, and certificate analysis run as part of every scan, '
      + 'adding a certificate handshake per host on top of this.'
    : '';

  const Wrapper = embedded ? 'div' : 'div';
  return html`<${Wrapper} class=${embedded ? '' : 'card'}
    style=${embedded ? '' : 'margin-bottom:var(--space-4)'}>
    ${!embedded && html`<${CardTitle} topic="scan.run">Run a scan<//>`}

    ${!busy && html`<div>
      <p class="subtle" style="margin:0 0 10px">
        ${embedded
          ? html`Finds subdomains of the domains you enter, probes what answers,
              and files the result in this project.`
          : html`Finds subdomains, probes what answers, and files the result in${' '}
              <strong>${project || 'this project'}</strong> — the same as uploading
              a file, without the round trip.`}
      </p>

      <div style="display:flex;gap:var(--space-2);flex-wrap:wrap;align-items:flex-start">
        <div style="flex:1;min-width:280px">
          <label class="subtle" style="display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-1)">
            <span>Domains, IP addresses, and/or address ranges — one per line, or comma separated</span>
            <span class="btn" style="cursor:pointer;white-space:nowrap">Import .txt, .csv or .xlsx
              <input type="file" accept=".txt,.csv,.xlsx" style="display:none"
                onChange=${(e) => { importFile(e.target.files[0]); e.target.value = ''; }} /></span>
          </label>
          <textarea class="input" rows="4" style="width:100%"
            placeholder=${'acme.com\nacme.co.uk\n203.0.113.0/24'}
            value=${targets}
            onInput=${(e) => setTargets(e.target.value)}></textarea>
          ${importNote ? html`<div class="banner info" style="margin-top:var(--space-1)">
            ${importNote.added} target${importNote.added === 1 ? '' : 's'} read from the file.
            ${importNote.skipped ? ` ${importNote.skipped} line${importNote.skipped === 1 ? ' was' : 's were'} not a domain or address and ${importNote.skipped === 1 ? 'was' : 'were'} skipped.` : ''}
            ${importNote.disabled.length ? html` <strong>Disabled for this project, so a scan will refuse them:</strong> ${importNote.disabled.join(', ')}.` : ''}
          </div>` : null}
          ${importError ? html`<div class="banner error" style="margin-top:var(--space-1)">${importError}</div>` : null}
          <div class="subtle" style="margin-top:var(--space-1)">
            ${breakdown.total
              ? html`
                  ${breakdown.domains ? `${breakdown.domains} domain${breakdown.domains === 1 ? '' : 's'}` : ''}
                  ${breakdown.domains && (breakdown.ips || breakdown.cidrs) ? ' · ' : ''}
                  ${breakdown.ips ? `${breakdown.ips} address${breakdown.ips === 1 ? '' : 'es'}` : ''}
                  ${breakdown.ips && breakdown.cidrs ? ' · ' : ''}
                  ${breakdown.cidrs ? `${breakdown.cidrs} range${breakdown.cidrs === 1 ? '' : 's'}` : ''}
                  ${breakdown.unknown ? html` · <span style="color:var(--status-high)">${breakdown.unknown} not understood</span>` : ''}
                  ${domainCount ? html` — subdomains of ${domainCount === 1 ? 'it' : 'all of them'} are found, merged, and probed as one scan.${estimate ? html` ${estimate}` : ''}` : ''}
                  ${correlateEstimate ? html` ${correlateEstimate}` : ''}
                `
              : html`Add every domain the organisation owns — live brands, country
                  domains, parked and defensive registrations — plus any IP addresses
                  or ranges you want probed directly. A domain you forget is a domain
                  nobody is watching.`}
          </div>
        </div>
        <div style="min-width:200px">
          <label class="subtle" style="display:block;margin-bottom:var(--space-1)">
            Label (optional)
          </label>
          <input class="input" style="width:100%"
            placeholder="e.g. 2026-07 monthly"
            value=${label} onInput=${(e) => setLabel(e.target.value)} />
        </div>
      </div>

      ${options && html`<div style="margin-top:var(--space-3)">
        <${PortPicker} options=${options} profile=${profile}
          setProfile=${setProfile} customPorts=${customPorts}
          setCustomPorts=${setCustomPorts} />
      </div>`}

      <${ScanPresets} shodanInternetdb=${shodanInternetdb} deepFingerprint=${deepFingerprint}
        screenshots=${screenshots} wayback=${wayback} saasDns=${saasDns} permutations=${permutations}
        emailAuth=${emailAuth}
        onChoose=${(values) => {
          setShodanInternetdb(values.shodanInternetdb);
          setDeepFingerprint(values.deepFingerprint);
          setScreenshots(values.screenshots);
          setWayback(values.wayback);
          setSaasDns(values.saasDns);
          setPermutations(values.permutations);
          setEmailAuth(values.emailAuth);
        }} />

      ${!hasNonDomainTargets || domainCount ? html`<div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${subfinder}
            onChange=${(e) => setSubfinder(e.target.checked)} />
          <span class="label">Find subdomains first (passive sources only)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${subfinder
            ? 'Untick to probe only the domains you typed.'
            : 'Only the domains above will be probed.'}
        </div>
      </div>` : null}

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${neighbourPtr}
            onChange=${(e) => setNeighbourPtr(e.target.checked)} />
          <span class="label">Look for neighbouring addresses (reverse DNS)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          Checks the other addresses in each known /24 by DNS only. Nothing is
          sent to those addresses. A name is probed only if it is under one of
          your domains.
        </div>
      </div>

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${shodanInternetdb}
            onChange=${(e) => setShodanInternetdb(e.target.checked)} />
          <span class="label">Ask Shodan InternetDB about your addresses (PASSIVE, opt-in)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${shodanInternetdb
            ? 'On. Your scan addresses are sent to Shodan (internetdb.shodan.io), a third party. Shodan\'s recorded ports, hostnames and known vulnerabilities come back. Nothing is sent to the targets.'
            : 'Off. When on, your addresses are sent to Shodan, a third party, to look up what it has already recorded about them.'}
        </div>
      </div>

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${wayback}
            onChange=${(e) => setWayback(e.target.checked)} />
          <span class="label">Old URLs from the Wayback Machine (PASSIVE, opt-in)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${wayback
            ? 'On. Your domains are sent to the Internet Archive (web.archive.org), a third party, which returns the URLs it stored under them. Only names that still resolve in DNS are probed. The target receives no request.'
            : 'Off. When on, finds hosts and paths that were public once and may still run. Your domains are sent to the Internet Archive.'}
        </div>
      </div>

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${saasDns}
            onChange=${(e) => setSaasDns(e.target.checked)} />
          <span class="label">Cloud services named in DNS records (PASSIVE DNS only, opt-in)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${saasDns
            ? 'On. The TXT and MX records of your domains are read for services such as Microsoft 365, Google Workspace or Mailchimp. A record shows a service was set up for the domain, not that it is still in use.'
            : 'Off. When on, reads the TXT and MX records of your domains to see which cloud services they name.'}
        </div>
      </div>

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${emailAuth}
            onChange=${(e) => setEmailAuth(e.target.checked)} />
          <span class="label">Email records: SPF, DKIM and DMARC (DNS only, opt-in)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${emailAuth
            ? 'On. Reads the mail-authentication records of each typed domain: whether mail may be sent as the domain (SPF), whether it is signed (DKIM, under common selectors only) and what a receiver does with forged mail (DMARC). The lookups go to the domain\'s own name servers. No mail server is contacted.'
            : 'Off. When on, reads the SPF, DKIM and DMARC records of each typed domain. The lookups go to the domain\'s own name servers.'}
        </div>
      </div>

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${permutations}
            onChange=${(e) => setPermutations(e.target.checked)} />
          <span class="label">Names built from known ones, such as dev-api (ACTIVE, opt-in)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${permutations
            ? 'On. Up to 2,000 names per domain are tried as DNS queries to the domain\'s own name servers, at 25 a second. Wildcard zones are filtered out. Only the domains you typed are used.'
            : 'Off. When on, tries names such as dev-api or api-old under your domains. Each name is a DNS query to the domain\'s name servers.'}
        </div>
      </div>

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${deepFingerprint}
            onChange=${(e) => setDeepFingerprint(e.target.checked)} />
          <span class="label">Deep fingerprint (ACTIVE, opt-in)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${deepFingerprint
            ? 'On. Each live endpoint is sent a few GET requests for published files (package.json, composer.json, WordPress readme, Drupal and Joomla version files). The target receives those requests.'
            : 'Off. When on, each live endpoint receives a few GET requests for published version files. This is active traffic to the target.'}
        </div>
      </div>

      <div style="margin-top:var(--space-3)">
        <label class="facet-row" style="width:auto">
          <input type="checkbox" checked=${screenshots}
            onChange=${(e) => setScreenshots(e.target.checked)} />
          <span class="label">Screenshot the start page (ACTIVE, opt-in)</span>
        </label>
        <div class="subtle" style="margin-left:22px">
          ${screenshots
            ? 'On. A headless browser loads each live endpoint and runs its JavaScript, which loads the page\'s own resources. The target and its third-party scripts receive that visit. Needs Chromium on the scanner.'
            : 'Off. When on, a headless browser loads each live endpoint. That is active traffic, the same as a visitor.'}
        </div>
      </div>

      <${BruteForcePanel} enabled=${bruteForce} onEnabled=${setBruteForce}
        wordlist=${bruteWordlist} onWordlist=${setBruteWordlist}
        rate=${bruteRate} onRate=${setBruteRate} />

      ${options && html`<div style="margin-top:var(--space-3)">
        <button class="btn btn-sm" onClick=${() => setAdvanced(!advanced)}>
          ${advanced ? '▾' : '▸'} Advanced
        </button>
        ${advanced && html`<div style="margin-top:var(--space-2)">
          <p class="subtle" style="margin:0 0 8px">
            Every check runs on every scan — technology ID, TLS certificates,
            favicons, JARM, ASN, response bodies, redirects — nothing here is
            optional. The only thing left to tune is how fast it probes.
          </p>
          <div style="display:flex;gap:var(--space-2);align-items:center">
            <span class="subtle">Requests per second</span>
            <input class="input" type="number" style="width:90px"
              min=${options.limits.rate_limit[0]}
              max=${options.limits.rate_limit[1]}
              value=${rateLimit}
              onInput=${(e) => setRateLimit(e.target.value)} />
            <span class="subtle">Lower is politer, and less likely to be
              rate-limited or noticed.</span>
          </div>
        </div>`}
      </div>`}

      <div class="banner" style="margin-top:var(--space-4)">
        <span>▲</span><div>
          ${breakdown.cidrs > 0 ? html`<div style="margin-bottom:var(--space-2)">
            ${cidrAddressTotal
              ? html`<strong>${num(cidrAddressTotal)} addresses</strong> across
                  ${breakdown.cidrs} range${breakdown.cidrs === 1 ? '' : 's'} would be
                  probed — shown here because a range's size isn't obvious from its
                  prefix alone.`
              : html`${breakdown.cidrs} address range(s) entered — the exact
                  address count is confirmed once each range is expanded.`}
          </div>` : null}
          <label class="facet-row" style="width:auto;align-items:flex-start">
            <input type="checkbox" checked=${authorised}
              onChange=${(e) => setAuthorised(e.target.checked)} />
            <span><strong>I am authorised to scan these targets.</strong>
              <div>This sends real requests to real infrastructure. Scanning
                something you do not own or have written permission to test may be
                unlawful.</div></span>
          </label>
        </div>
      </div>

      ${targets.trim() ? html`<${PreflightPanel} plan=${plan} error=${planError} />` : null}

      <div style="margin-top:var(--space-3);display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap">
        <button class="btn btn-primary"
          disabled=${!authorised || !targets.trim() || !project || !!portSelectionError(profile, customPorts)}
          onClick=${start}>Start scan</button>
        ${edition.pro ? html`<button class="btn"
          disabled=${!targets.trim() || !project}
          onClick=${() => { setShowSchedule(!showSchedule); setScheduled(false); }}>
          Schedule scan</button>` : null}
        ${!project && html`<span class="subtle">Choose a project first.</span>`}
      </div>

      ${showSchedule && html`<div class="card" style="margin-top:var(--space-3)">
        <p class="subtle" style="margin:0 0 8px">
          Runs this same target list on its own, on a cadence — nobody has to
          remember to come back and click Start scan.
        </p>
        ${scheduled
          ? html`<div class="banner success" style="margin:0"><span>✓</span>
              <div>Schedule saved. Manage it any time from: <strong>Configuration → Scans &amp; projects</strong>.</div></div>`
          : (edition.pro ? html`<${edition.pro.ScheduleForm} project=${project}
              initialTargets=${targets} initialProfile=${profile}
              initialCustomPorts=${customPorts}
              initialAuthorised=${authorised}
              onCreated=${() => setScheduled(true)}
              onCancel=${() => setShowSchedule(false)} />` : null)}
      </div>`}
    </div>`}

    ${busy && html`<${ScanProgress} job=${job}
      onApprove=${async () => {
        try {
          const next = await store.scanApprove(job.job_id);
          setJob({ ...next, state: 'running', progress: {} });
        } catch (e) { setError(e.message); }
      }}
      onCancel=${async () => {
        try { await store.scanCancel(job.job_id); } catch (e) { setError(e.message); }
      }} />`}

    ${job && !ACTIVE.includes(job.state)
      ? html`<${ScanOutcome} job=${job} onDismiss=${() => setJob(null)} />`
      : null}

    ${error && html`<div class="banner error" style="margin-top:var(--space-3)">
      <span>✕</span><div>${error}</div></div>`}
  <//>`;
}

const PHASES = {
  starting: 'Starting',
  enumerating: 'Finding subdomains',
  resolving_targets: 'Resolving targets',
  awaiting_approval: 'Waiting for you',
  port_scanning: 'Scanning for open ports',
  probing: 'Probing hosts',
  correlating: 'Correlating assets',
  ingesting: 'Analysing results',
};

/** The ports a tool was asked for, shortened so a 500-port list stays readable. */
function PortList({ ports }) {
  const shown = ports.slice(0, 60).join(', ');
  const more = ports.length > 60 ? ` … +${ports.length - 60} more` : '';
  return html`<span style="font-family:var(--font-mono);font-size:12px">${shown}${more}</span>`;
}

/** Open ports found so far, lowest first: "443 (12), 8443 (2)". */
function openPortsLabel(openByPort) {
  const entries = Object.entries(openByPort || {}).sort((a, b) => Number(a[0]) - Number(b[0]));
  if (!entries.length) return 'none yet';
  return entries.map(([port, count]) => `${port} (${count})`).join(', ');
}

/** What the scan is sending right now: the ports naabu checks, the open ports it has
 *  found, and which ports httpx is asked to probe. Filled in by the runner. */
function ActivityPanel({ activity }) {
  const naabu = activity && activity.naabu;
  const httpx = activity && activity.httpx;
  const showNaabu = naabu && naabu.state !== 'skipped';
  if (!showNaabu && !httpx) return null;
  const stateText = (st) => (st === 'running' ? 'running' : st === 'done' ? 'finished' : st);
  return html`<div class="card" style="margin-bottom:var(--space-3);padding:10px 12px">
    <div class="subtle" style="font-size:11px;text-transform:uppercase;letter-spacing:0.06em;margin-bottom:6px">
      What the scan is sending
    </div>
    ${showNaabu ? html`<div style="margin-bottom:var(--space-2)">
      <strong>Port scan (naabu)</strong>
      <span class="subtle"> · ${stateText(naabu.state)}</span>
      ${naabu.ports ? html`<div style="margin-top:var(--space-1)">
        Checking ${num(naabu.ports.length)} port(s) on ${num(naabu.hosts)} host(s):
        <${PortList} ports=${naabu.ports} />
      </div>` : null}
      <div style="margin-top:var(--space-1)">Open so far: ${openPortsLabel(naabu.open_by_port)}</div>
      ${naabu.command ? html`<details style="margin-top:var(--space-1)">
        <summary class="subtle" style="cursor:pointer">command</summary>
        <code style="font-size:11px;word-break:break-all">${naabu.command}</code>
      </details>` : null}
    </div>` : null}
    ${httpx ? html`<div>
      <strong>Web probe (httpx)</strong>
      <span class="subtle"> · ${stateText(httpx.state)}</span>
      <div style="margin-top:var(--space-1)">
        Probing ${num(httpx.hosts)} ${httpx.ports ? 'host(s)' : 'host:port pair(s)'}: ${httpx.mode}
        ${httpx.ports ? html` <${PortList} ports=${httpx.ports} />` : null}
      </div>
      ${httpx.command ? html`<details style="margin-top:var(--space-1)">
        <summary class="subtle" style="cursor:pointer">command</summary>
        <code style="font-size:11px;word-break:break-all">${httpx.command}</code>
      </details>` : null}
    </div>` : null}
  </div>`;
}

function ScanProgress({ job, onApprove, onCancel }) {
  const p = job.progress || {};
  const phase = PHASES[p.phase] || PHASES[job.state] || job.state;

  if (job.state === 'awaiting_approval') {
    return html`<div class="banner" style="margin-bottom:0">
      <span>▲</span><div>
        <strong>Found ${num(job.hosts_found)} hosts.</strong> Nothing has been
        probed yet — enumeration only reads public sources.
        <div style="margin-top:6px">Probing means sending requests to every one of
          them. On an estate this size that is a lot of traffic, and it will show up
          in someone's logs.</div>
        ${(job.host_sample || []).length ? html`<div class="subtle"
          style="margin-top:6px;font-family:var(--font-mono);font-size:11px">
          ${job.host_sample.slice(0, 6).join(', ')}${' '}
          ${job.hosts_found > 6 ? `… and ${num(job.hosts_found - 6)} more` : ''}
        </div>` : null}
        <div style="margin-top:var(--space-3);display:flex;gap:var(--space-2)">
          <button class="btn btn-primary" onClick=${onApprove}>
            Probe all ${num(job.hosts_found)} hosts
          </button>
          <button class="btn" onClick=${onCancel}>Stop here</button>
        </div>
      </div></div>`;
  }

  const elapsed = p.elapsed || 0;
  const mins = Math.floor(elapsed / 60);

  return html`<div>
    <div class="banner info" style="margin-bottom:var(--space-3)">
      <span>⧗</span><div>
        <strong>${phase}.</strong>${' '}${p.message || ''}
        <div class="subtle" style="margin-top:var(--space-1)">
          ${p.domains_total > 1
            ? `domain ${p.domains_done || 0} of ${p.domains_total} · ` : ''}
          ${p.hosts_found ? `${num(p.hosts_found)} hosts` : ''}
          ${p.endpoints_found ? ` · ${num(p.endpoints_found)} live endpoints` : ''}
          ${elapsed ? ` · ${mins ? `${mins}m ` : ''}${elapsed % 60}s elapsed` : ''}
        </div>
        ${p.hosts_total && p.phase === 'probing' ? html`<div class="bar"
          style="margin-top:var(--space-2);max-width:320px">
          <span style=${`width:${Math.min(100, (p.endpoints_found / p.hosts_total) * 100)}%;background:var(--color-primary)`}></span>
        </div>
        <div class="subtle" style="margin-top:2px">
          Probing ${num(p.hosts_total)} hosts. A host with nothing listening
          produces no row, so this bar is a floor rather than a percentage.
        </div>` : null}
      </div></div>
    ${(p.failures || []).length ? html`<div class="banner" style="margin-bottom:var(--space-3)">
      <span>▲</span><div>
        <strong>${p.failures.length} tool call${p.failures.length === 1 ? '' : 's'}
          failed after retrying.</strong>
        <div class="subtle" style="margin-top:var(--space-1)">
          These targets did not make it into this run's results.
        </div>
        <div class="kv" style="margin-top:6px;max-height:120px;overflow:auto;font-size:11px">
          ${p.failures.map((f) => html`<div>${f.tool}: ${f.target} — ${f.error}</div>`)}
        </div>
      </div></div>` : null}
    <${ActivityPanel} activity=${p.activity || {}} />
    <button class="btn btn-sm btn-danger" onClick=${onCancel}>Stop the scan</button>
    ${(p.log || []).length ? html`<details style="margin-top:var(--space-3)">
      <summary class="subtle" style="cursor:pointer">Activity</summary>
      <pre class="kv" style="margin-top:6px;padding:8px;max-height:160px;overflow:auto;font-size:11px">${p.log.slice(-15).join('\n')}</pre>
    </details>` : null}
  </div>`;
}

function ScanOutcome({ job, onDismiss }) {
  if (job.state === 'done' && job.run) {
    const s = job.run.summary || {};
    return html`<div class="banner info" style="margin-bottom:0">
      <span>✓</span><div>
        <strong>Scan complete — filed as ${job.run.run_key}.</strong>${' '}
        ${num(job.run.endpoint_count)} endpoints across
        ${' '}${num(job.run.host_count)} hosts.
        ${s.real_endpoints !== undefined ? html`<div style="margin-top:var(--space-1)">
          ${num(s.real_endpoints)} are real services — the rest are proxy aliases
          and scan artefacts, which are set aside rather than counted.
        </div>` : null}
        ${(job.run.warnings || []).map((w) => html`
          <div class="subtle">▲ ${w}</div>`)}
        <div style="margin-top:var(--space-2)">
          <button class="btn btn-sm" onClick=${onDismiss}>Run another</button>
        </div>
      </div></div>`;
  }

  if (job.state === 'empty') {
    // Not a failure — the target genuinely had nothing to probe or nothing
    // answered (dead domain, no subdomains, nothing live on the ports this
    // profile checks). Same calm styling as the "Trends need two scans"
    // empty states elsewhere, not the alarming red error banner.
    return html`<div class="banner info" style="margin-bottom:0">
      <span>○</span><div>
        <strong>Nothing to scan.</strong>${' '}
        ${job.error || ''}
        <div style="margin-top:var(--space-2)">
          <button class="btn btn-sm" onClick=${onDismiss}>Try again</button>
        </div>
      </div></div>`;
  }

  const cancelled = job.state === 'cancelled';
  return html`<div class=${`banner ${cancelled ? '' : 'error'}`}
    style="margin-bottom:0">
    <span>${cancelled ? '⊘' : '✕'}</span><div>
      <strong>${cancelled ? 'Scan stopped.' : 'Scan failed.'}</strong>${' '}
      ${job.error || ''}
      <div style="margin-top:var(--space-2)">
        <button class="btn btn-sm" onClick=${onDismiss}>Try again</button>
      </div>
    </div></div>`;
}

export { Help };
