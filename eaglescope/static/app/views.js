// Views. Phase 1 ships Overview, Endpoints, Hosts, Coverage, and Runs.
// Risk scoring, findings, trends, and diff arrive in later phases, so anything
// that needs them says so rather than showing an empty box.

import { h } from 'preact';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import htm from 'htm';
import { SNAP, authFetch, store } from './store.js';
import { Facets } from './facets.js';
import { ColumnPicker, DataGrid } from './grid.js';

// Grouping by domain needs the whole result on one screen, so it loads up to this many rows.
const GROUP_FETCH_ROWS = 2000;
import { coveringName, disableNames, enableNames, hostOnly, Notice, useDisabledNames, isDisabledHost } from './disable.js';
import { Drawer } from './drawer.js';
import { edition } from './edition.js';
import { QueryLegend } from './legend.js';
import { AiIcon } from './icons.js';
import { replaceWord, suggestFor } from './suggest.js';
import { SEVERITY, SeverityChip } from './risk.js';
import { Sparkline } from './charts.js';
import { FlowChart, PostureRing } from './dashboard.js';
import { DangerZone, DeleteRunButton, ProjectChooser } from './manage.js';
import { NotifyCard } from './notify.js';
import { CardTitle } from './help.js';
import { ScanPanel } from './scan.js';
import {
  describeFilters, downloadText, num, parseOmnibox, responseClassMeta, titleCase, when,
} from './lib.js';

const html = htm.bind(h);

// ── Overview ────────────────────────────────────────────────────────────────

const KPIS = [
  { key: 'endpoints', label: 'Endpoints probed',
    note: 'Unique host and port pairs after collapsing repeat probes.' },
  { key: 'real_endpoints', label: 'Real endpoints',
    note: 'Excludes scan artefacts and Cloudflare alias ports.' },
  { key: 'hosts', label: 'Hosts' },
  { key: 'serving', label: 'Serving content',
    note: 'Returning an application response, not a block or an error.' },
  { key: 'no_waf', label: 'No WAF in front',
    note: 'Serving content with no WAF or CDN inspecting traffic.' },
  { key: 'origin_exposed', label: 'Reached directly',
    note: 'No managed proxy or platform at all.' },
  { key: 'auth_surfaces', label: 'Login surfaces' },
  { key: 'mgmt_surfaces', label: 'Management consoles' },
  { key: 'remote_access', label: 'Remote-access portals' },
  { key: 'broken_origin', label: 'Broken or missing origin',
    note: 'Cloudflare cannot reach the origin — includes takeover candidates.' },
  { key: 'nonprod_exposed', label: 'Non-production reachable' },
  { key: 'unique_ips', label: 'Distinct IPs' },
];

// Headline tiles that have a stored per-run trend, and the trend metric each one reads.
const KPI_TREND = {
  real_endpoints: 'real_endpoints', hosts: 'hosts', no_waf: 'no_waf_hosts',
  origin_exposed: 'origin_exposed_hosts', mgmt_surfaces: 'mgmt_surfaces',
  remote_access: 'remote_access', nonprod_exposed: 'nonprod_exposed',
};

/** Higher is worse everywhere in the UI, so the stored index (higher is better) is inverted here. */
function residualRisk(index) {
  return index == null ? '—' : 100 - index;
}

function coverageChip(value) {
  if (value == null) return html`<span class="subtle">—</span>`;
  const pct = Math.round(value * 100);
  if (value >= 0.6) return html`<span class="subtle">${pct}%</span>`;
  return html`<span class="chip" data-state="warn" title="Some checks were not collected for this host, so its score is not complete.">
    ${pct}% · partly assessed</span>`;
}

const QUALITY_GRADE = { good: 'Good', fair: 'Fair', poor: 'Poor', none: 'No data' };

function ScanQualityCard({ quality }) {
  const passed = quality.checks.filter((c) => c.passed).length;
  return html`<div class="card" style="margin-bottom:var(--space-4)">
    <h3>Scan quality: ${QUALITY_GRADE[quality.grade] || quality.grade}
      <span class="subtle" style="font-weight:normal"> · ${passed} of ${quality.total} checks passed</span></h3>
    <p class="kpi-note" style="margin:0 0 10px">Whether this scan is complete enough to read
      its scores. A failed check is a reason to re-scan or re-check, not a verdict on the estate.</p>
    <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:var(--space-3)">
      ${quality.checks.map((c) => html`<div class="kpi-card" style="padding:10px 12px">
        <div style="display:flex;justify-content:space-between;gap:var(--space-2);align-items:baseline">
          <strong>${c.label}</strong>
          <span class="chip" data-state=${c.passed ? 'good' : 'warn'}>${c.passed ? 'pass' : 'check'}</span>
        </div>
        <div class="kpi-note">${c.key === 'complete'
          ? (c.passed ? 'Yes' : 'No: the run was cut short')
          : `${Math.round(c.value * 100)}% (needs ${Math.round(c.threshold * 100)}%)`}</div>
        <div class="kpi-note">${c.why}</div>
      </div>`)}
    </div>
  </div>`;
}

/** Close the <details> menu that holds the clicked item. */
function closeMenu(event) {
  const details = event.currentTarget.closest('details');
  if (details) details.open = false;
}

// Screenshots for visual triage: the riskiest endpoints first, each with its
// status, title and risk under the picture. A card opens the same drawer as a
// grid row. The filter is debounced so typing does not fire a request per key.
export function GalleryView({ run, project }) {
  const [items, setItems] = useState(null);
  const [total, setTotal] = useState(0);
  const [everything, setEverything] = useState(0);
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const PAGE = 60;

  const params = (offset, q) => {
    const p = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
    if (run) p.set('run', run);
    if (project) p.set('project', project);
    if (q) p.set('q', q);
    return p;
  };

  useEffect(() => {
    let live = true;
    setError(null);
    const timer = setTimeout(() => {
      authFetch(`/api/gallery?${params(0, query)}`).then((r) => r.json()).then((d) => {
        if (!live) return;
        if (d.error) { setError(d.error); return; }
        setItems(d.items); setTotal(d.total); setEverything(d.all);
      }).catch((e) => { if (live) setError(e.message); });
    }, 250);
    return () => { live = false; clearTimeout(timer); };
  }, [run, project, query]);

  const shotSrc = (endpoint) => {
    const p = new URLSearchParams({ endpoint });
    if (run) p.set('run', run);
    if (project) p.set('project', project);
    return `/api/evidence/screenshot?${p}`;
  };

  const loadMore = () => {
    setBusy(true);
    authFetch(`/api/gallery?${params(items.length, query)}`).then((r) => r.json()).then((d) => {
      setItems((prev) => [...(prev || []), ...(d.items || [])]);
      setBusy(false);
    }).catch((e) => { setError(e.message); setBusy(false); });
  };

  if (error) {
    return html`<div class="view-scroll"><div class="empty">
      <h2>The screenshots could not be loaded</h2><p>${error}</p></div></div>`;
  }

  return html`<div class="view-scroll">
    <div class="toolbar">
      <input class="input" style="min-width:260px" placeholder="Filter by host or page title"
        value=${query} onInput=${(e) => setQuery(e.target.value)} />
      <span class="subtle">${items === null ? 'Loading…'
        : `${total} of ${everything} endpoints have a screenshot · riskiest first`}</span>
    </div>
    ${items && items.length === 0 ? html`<div class="empty">
      <h2>${query ? 'Nothing matches that filter' : 'No screenshots in this scan'}</h2>
      <p>Screenshots come from a scan run with the screenshot option, with Chromium
        installed on the scanner.</p></div>` : null}
    <div class="gallery">
      ${(items || []).map((it) => html`<button class="gallery-card" key=${it.endpoint_key}
        title=${it.endpoint_key} onClick=${() => setOpen(it.endpoint_key)}>
        <img loading="lazy" alt="" src=${shotSrc(it.endpoint_key)} />
        <span class="gallery-meta">
          <span class="gallery-host">${it.host}${it.port ? `:${it.port}` : ''}</span>
          <span class="gallery-title">${it.title || '(no page title)'}</span>
          <span class="gallery-line">
            ${it.status_code ? html`<span class="chip">${it.status_code}</span>` : null}
            ${it.risk_band ? html`<span class="chip">${it.risk_band}${it.risk_score != null ? ` · ${it.risk_score}` : ''}</span>` : null}
          </span>
        </span>
      </button>`)}
    </div>
    ${items && items.length < total ? html`<div class="toolbar">
      <button class="btn" disabled=${busy} onClick=${loadMore}>
        ${busy ? 'Loading…' : `Load ${Math.min(PAGE, total - items.length)} more`}</button></div>` : null}
    ${open ? html`<${Drawer} endpointKey=${open} run=${run} project=${project}
      onClose=${() => setOpen(null)} />` : null}
  </div>`;
}

export function OverviewView({ run, project, onNavigate }) {
  const [data, setData] = useState(null);
  const [risk, setRisk] = useState(null);
  const [trends, setTrends] = useState(null);
  const [visuals, setVisuals] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    store.summary(run, project).then(setData).catch((e) => setError(e.message));
    const q = new URLSearchParams();
    if (run) q.set('run', run);
    if (project) q.set('project', project);
    authFetch(`/api/risk?${q}`).then((r) => r.json())
      .then((d) => setRisk(d.error ? null : d)).catch(() => setRisk(null));
    // Trend lines and the progress flow are extras: a failure leaves the page without them.
    authFetch(`/api/trends?${q}`).then((r) => r.json())
      .then((d) => setTrends(d.error ? null : d)).catch(() => setTrends(null));
    authFetch(`/api/visuals?${q}`).then((r) => r.json())
      .then((d) => setVisuals(d.error ? null : d)).catch(() => setVisuals(null));
  }, [run, project]);

  // Residual risk of the previous run, from the stored trend point, for the ring's change line.
  const previousResidual = (() => {
    const prev = visuals && visuals.previous_run;
    const series = trends && trends.metrics && trends.metrics.posture_index_endpoint;
    if (!prev || !series) return null;
    const point = series.points.find((p) => p.run_id === prev.id);
    return point ? 100 - point.value : null;
  })();

  if (error) {
    return html`<div class="view-scroll"><div class="empty">
      <h2>Nothing ingested yet</h2>
      <p class="muted">${error}</p>
      <button class="btn btn-primary" onClick=${() => onNavigate('runs')}>
        Upload an httpx CSV</button>
    </div></div>`;
  }
  if (!data) return html`<div class="loading">Loading…</div>`;

  const s = data.summary || {};
  const r = data.run || {};
  const warnings = r.warnings || [];
  const total = s.endpoints || 1;

  const composition = [
    { key: 'real_endpoints', label: 'Real endpoints', value: s.real_endpoints,
      colour: 'var(--series-1)' },
    { key: 'cf_alias_ports', label: 'Cloudflare alias ports', value: s.cf_alias_ports,
      colour: 'var(--series-4)' },
    { key: 'scan_artifacts', label: 'Scan artefacts', value: s.scan_artifacts,
      colour: 'var(--color-text-subtle)' },
  ];

  return html`<div class="view-scroll">
    ${r.incomplete ? html`<div class="banner">
      <span>▲</span>
      <div><strong>This run may be incomplete.</strong>${' '}
        ${warnings.map((w) => html`<div>${w}</div>`)}
        Trend comparisons against a truncated scan read as a false improvement.
      </div>
    </div>` : null}

    ${risk ? html`<div class="card" style="margin-bottom:var(--space-4)">
      <${CardTitle} topic="exec.posture">Risk posture<//>
      <div style="display:flex;gap:26px;align-items:center;flex-wrap:wrap">
        <${PostureRing} value=${residualRisk(risk.residual_risk.index)} previous=${previousResidual} />
        <div>
          <div class="kpi-value">${residualRisk(risk.residual_risk.index)}<span
            class="muted" style="font-size:14px">/100</span></div>
          <div class="kpi-label">Residual risk</div>
          <div class="kpi-note">Higher is worse, like every score here. It is 100 minus
            the residual index on the Methodology tab. Formula there.</div>
        </div>
        <div>
          <div class="chip-list">
            ${Object.keys(SEVERITY)
              .filter((sev) => (risk.findings.by_severity || {})[sev])
              .map((sev) => html`
                <a href="#" onClick=${(e) => { e.preventDefault(); onNavigate('findings'); }}>
                  <${SeverityChip} severity=${sev}
                    count=${risk.findings.by_severity[sev]} /></a>`)}
          </div>
          <div class="kpi-label" style="margin-top:var(--space-1)">
            ${`${num(risk.findings.total)} findings across `
              + `${num(risk.findings.affected_hosts)} hosts`}</div>
          <div class="kpi-note">Deduplicated per rule and host.</div>
        </div>
      </div>
      ${(risk.skipped_rules || []).length ? html`<div class="kpi-note"
        style="margin-top:var(--space-3)">
        ${risk.skipped_rules.length} rule(s) could not be evaluated because this
        scan did not collect the data they need — they are skipped, not scored as
        passing. See Coverage for the flags that would fill them in.
      </div>` : null}
    </div>` : null}

    ${risk && risk.scan_quality ? html`<${ScanQualityCard} quality=${risk.scan_quality} />` : null}

    ${risk && (risk.top_hosts || []).length ? html`<div class="card"
      style="margin-bottom:var(--space-4)">
      <h3>Highest-risk hosts</h3>
      <p class="kpi-note" style="margin:0 0 8px">Total is the worst endpoint's. The three
        parts are each the worst endpoint's in that area: exposure out of 30, hygiene
        and sensitivity out of 25 each, and known exploitation out of 20 (CISA's list).
        Coverage is the least-collected endpoint.</p>
      <div class="scroll-x"><table class="plain">
        <thead><tr><th>Host</th><th>Band</th><th class="right">Score</th>
          <th class="right" title="How reachable it is (max 30)">Exposure</th>
          <th class="right" title="How well maintained it is (max 25)">Hygiene</th>
          <th class="right" title="How valuable it is to an attacker (max 25)">Sensitivity</th>
          <th class="right" title="Products CISA lists as exploited in the wild (max 20)">Known exploitation</th>
          <th class="right">Findings</th><th>Coverage</th><th>Environment</th></tr></thead>
        <tbody>${risk.top_hosts.slice(0, 8).map((hst) => html`<tr>
          <td><a href="#" onClick=${(e) => { e.preventDefault();
            onNavigate('exec', { filters: { host: [hst.host] } }); }}>
            ${hst.host_display || hst.host}</a></td>
          <td><${SeverityChip} severity=${hst.risk_band} /></td>
          <td class="num right"><strong>${hst.risk_score}</strong></td>
          <td class="num right">${hst.exposure ?? '—'}</td>
          <td class="num right">${hst.hygiene ?? '—'}</td>
          <td class="num right">${hst.sensitivity ?? '—'}</td>
          <td class="num right">${hst.known_exploitation ?? '—'}</td>
          <td class="num right">${hst.finding_count}</td>
          <td>${coverageChip(hst.coverage)}</td>
          <td>${hst.env}</td>
        </tr>`)}</tbody>
      </table></div>
    </div>` : null}

    <div class="grid-cards" style="margin-bottom:var(--space-4)">
      ${KPIS.filter((k) => s[k.key] !== undefined).map((k) => {
        const metric = trends && trends.metrics && KPI_TREND[k.key]
          && trends.metrics[KPI_TREND[k.key]];
        const points = metric ? metric.points.map((p) => p.value) : [];
        return html`<div class="card kpi">
          <div class="kpi-value">${num(s[k.key])}</div>
          <div class="kpi-label">${k.label}</div>
          ${k.note && html`<div class="kpi-note">${k.note}</div>`}
          ${points.length >= 2 && html`<div style="margin-top:6px" title="Across the recent runs">
            <${Sparkline} points=${points} width=${150} height=${26} /></div>`}
        </div>`;
      })}
    </div>

    ${visuals && visuals.flow && visuals.flow.available ? html`<div class="card"
      style="margin-bottom:var(--space-4)">
      <${CardTitle} topic="exec.posture">Progress since the last scan<//>
      <p class="kpi-note" style="margin:0 0 var(--space-3)">Findings open at ${' '}
        ${visuals.previous_run.label}, and where each one went.</p>
      <${FlowChart} flow=${visuals.flow} previousLabel=${visuals.previous_run.label} />
    </div>` : null}

    <div class="card" style="margin-bottom:var(--space-4)">
      <${CardTitle} topic="grid.artifacts">What this scan actually covered<//>
      <p class="muted" style="margin-top:0">
        Of ${num(s.endpoints)} probed endpoints, only ${num(s.real_endpoints)} are
        distinct services. The rest are Cloudflare proxy aliases of a site already
        counted, or artefacts of probing a TLS-only port over cleartext.
      </p>
      <div class="bar" style="height:14px">
        ${composition.map((seg) => seg.value > 0 && html`
          <span style=${`width:${(100 * seg.value / total).toFixed(2)}%;background:${seg.colour}`}
                title=${`${seg.label}: ${seg.value}`}></span>`)}
      </div>
      <div class="chip-list" style="margin-top:var(--space-2)">
        ${composition.map((seg) => html`<span class="chip">
          <span style=${`display:inline-block;width:8px;height:8px;border-radius:2px;background:${seg.colour}`}></span>
          ${seg.label} ${num(seg.value)}
        </span>`)}
      </div>
    </div>

    <div style="display:grid;gap:var(--space-3);grid-template-columns:repeat(auto-fit,minmax(300px,1fr))">
      <div class="card">
        <h3>Response classes</h3>
        <${Breakdown} data=${s.by_response_class} total=${total}
          labeller=${(k) => {
            const meta = responseClassMeta(k);
            return `${meta.glyph} ${meta.label}`;
          }}
          onPick=${(k) => onNavigate('exec', { filters: { response_class: [k] } })} />
      </div>
      <div class="card">
        <h3>Hosts by environment</h3>
        <${Breakdown} data=${s.by_env} total=${s.hosts || 1}
          labeller=${(k) => titleCase(k)}
          onPick=${(k) => onNavigate('exec', { filters: { env: [k] } })} />
      </div>
    </div>

    <div class="card" style="margin-top:var(--space-4)">
      <h3>Scan metadata</h3>
      <dl class="kv">
        <dt>Run</dt><dd><code>${r.run_key}</code></dd>
        <dt>Label</dt><dd>${r.label || '—'}</dd>
        <dt>Scan window</dt>
        <dd>${when(r.started_at)} → ${when(r.completed_at)}
          ${r.scan_duration_s
            ? html` <span class="muted">(${Math.round(r.scan_duration_s / 60)} min)</span>`
            : ''}</dd>
        <dt>Source rows</dt><dd>${num(r.row_count)}</dd>
        <dt>Ports probed</dt><dd>${(s.ports || []).join(', ')}</dd>
        <dt>Config version</dt><dd><code>${r.config_hash}</code></dd>
      </dl>
    </div>

    <div class="banner info" style="margin-top:var(--space-4)">
      Run-over-run deltas and trend charts arrive in the next phase. Everything
      shown here describes a single scan.
    </div>
  </div>`;
}

function Breakdown({ data, total, labeller, onPick }) {
  const entries = Object.entries(data || {});
  if (!entries.length) return html`<p class="subtle">No data.</p>`;
  const max = Math.max(...entries.map(([, v]) => v));
  return html`<table class="plain"><tbody>
    ${entries.map(([key, value]) => html`<tr>
      <td style="width:45%"><a href="#" onClick=${(e) => {
        e.preventDefault(); onPick && onPick(key);
      }}>${labeller ? labeller(key) : key}</a></td>
      <td style="width:35%">
        <div class="fill-bar"><span style=${`width:${(100 * value / max).toFixed(1)}%`}></span></div>
      </td>
      <td class="num right" style="width:20%">${num(value)}
        <span class="subtle">${((100 * value) / total).toFixed(0)}%</span></td>
    </tr>`)}
  </tbody></table>`;
}

// ── Endpoints grid ──────────────────────────────────────────────────────────

// The SPF, DKIM and DMARC summary of a domain, as chips for its row in the grouped view.
export function emailChips(entry) {
  if (!entry) return [];
  const chips = [];
  const spf = entry.spf;
  if (!spf) chips.push({ label: 'SPF missing', state: 'bad' });
  else if (spf.all === '+') chips.push({ label: 'SPF open (+all)', state: 'bad' });
  else if (spf.all === '-') chips.push({ label: 'SPF strict (-all)', state: 'good' });
  else if (spf.all === '~') chips.push({ label: 'SPF soft (~all)', state: 'info' });
  else chips.push({ label: 'SPF neutral', state: 'warn' });
  const dmarc = entry.dmarc;
  if (!dmarc) chips.push({ label: 'DMARC missing', state: 'bad' });
  else if (dmarc.policy === 'reject') chips.push({ label: 'DMARC reject', state: 'good' });
  else if (dmarc.policy === 'quarantine') chips.push({ label: 'DMARC quarantine', state: 'info' });
  else chips.push({ label: 'DMARC monitor only', state: 'warn' });
  const selectors = (entry.dkim && entry.dkim.selectors) || [];
  chips.push(selectors.length
    ? { label: `DKIM found (${selectors.join(', ')})`, state: 'good' }
    : { label: 'DKIM not seen', state: 'neutral' });
  return chips;
}

export function EndpointsView({ run, project, catalog, state, onState, extraFilters,
                               onSaveColumnsDefault }) {
  const [result, setResult] = useState(null);
  const [facets, setFacets] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [drawerKey, setDrawerKey] = useState(null);
  // Rows picked for a technical re-check. Kept across pages and filters, and
  // cleared when the project changes, since keys are only meaningful within one.
  const [picked, setPicked] = useState(() => new Set());
  const [recheckOpen, setRecheckOpen] = useState(false);
  const [legendOpen, setLegendOpen] = useState(false);
  // Group the rows by the domain they belong to (a domain row expands to its hosts).
  const [byDomain, setByDomain] = useState(false);
  // SPF, DKIM and DMARC per typed domain, shown on the domain rows when grouping is on.
  const [emailByDomain, setEmailByDomain] = useState({});
  useEffect(() => {
    if (!byDomain) return undefined;
    let cancelled = false;
    store.emailAuth(run, project)
      .then((res) => {
        if (cancelled) return;
        const map = {};
        for (const entry of res.domains || []) map[entry.domain] = entry;
        setEmailByDomain(map);
      })
      .catch(() => !cancelled && setEmailByDomain({}));
    return () => { cancelled = true; };
  }, [run, project, byDomain]);
  const [products, setProducts] = useState([]);
  const [barFocus, setBarFocus] = useState(false);
  const [suggestIndex, setSuggestIndex] = useState(-1);
  // Plain-language questions (Settings → AI assistant). The answer is applied as a filter the
  // person can see and undo; nothing is run on their behalf.
  const [aiOn, setAiOn] = useState(false);
  const [askText, setAskText] = useState('');
  const [askBusy, setAskBusy] = useState(false);
  const [askNote, setAskNote] = useState('');
  const [askUndo, setAskUndo] = useState(null);
  useEffect(() => {
    if (edition.pro) edition.pro.proApi.aiStatus().then((d) => setAiOn(!!d.enabled)).catch(() => setAiOn(false));
  }, []);
  const askNow = async () => {
    setAskBusy(true); setAskNote('');
    try {
      const out = await edition.pro.proApi.askQuery(askText);
      if (!out.ok) {
        setAskNote(`Not applied: ${out.reasons.join('; ')}`);
      } else {
        setAskUndo({ filters: state.filters || {}, search: state.search || '', sort: state.sort });
        onState({ filters: out.filters, search: out.search, sort: out.sort || state.sort, page: 1 });
        setAskNote(out.explanation || 'Applied.');
      }
    } catch (e) {
      setAskNote(e.message);
    } finally {
      setAskBusy(false);
    }
  };
  const undoAsk = () => {
    if (!askUndo) return;
    onState({ filters: askUndo.filters, search: askUndo.search, sort: askUndo.sort, page: 1 });
    setAskUndo(null);
    setAskNote('Undone.');
  };
  useEffect(() => {
    let live = true;
    store.products(run, project).then((r) => live && setProducts(r.products || []))
      .catch(() => live && setProducts([]));
    return () => { live = false; };
  }, [run, project]);
  useEffect(() => { setPicked(new Set()); }, [project]);
  const togglePick = (key) => setPicked((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });
  const pickAll = (keys, on) => setPicked((prev) => {
    const next = new Set(prev);
    keys.forEach((k) => (on ? next.add(k) : next.delete(k)));
    return next;
  });
  const [showPicker, setShowPicker] = useState(false);
  // Visible by default — a collapse button hides it for more grid width,
  // rather than the filter surface being an extra click to find.
  const [showFacets, setShowFacets] = useState(true);
  const [omnibox, setOmnibox] = useState(state.search || '');
  const [saved, setSaved] = useState([]);
  const [savePrompt, setSavePrompt] = useState(false);
  const [columnsRemembered, setColumnsRemembered] = useState(false);
  const [saveName, setSaveName] = useState('');
  const gridWrapRef = useRef(null);

  // Disabled domains: the grid marks them, and the selection can disable or enable them.
  const disabled = useDisabledNames(project);
  const [gridNotice, setGridNotice] = useState(null);
  // Keys carry no host of their own, so the host of each row is kept as the rows arrive.
  const hostByKey = useRef(new Map());
  useEffect(() => {
    if (result) for (const r of result.rows) hostByKey.current.set(r.endpoint_key, r.host);
  }, [result]);
  const pickedHosts = () => [...new Set([...picked].map((k) => hostByKey.current.get(k) || hostOnly(k)))];

  const disableSelected = async () => {
    const hosts = pickedHosts();
    try {
      const res = await disableNames(project, hosts);
      const newNames = res.added || [];
      setPicked(new Set());
      disabled.reload();
      setGridNotice(newNames.length
        ? { text: `${newNames.length} disabled: ${newNames.join(', ')}. Nothing is sent to them or their subdomains until you enable them again.`,
          undoLabel: 'Undo', onUndo: async () => { await enableNames(project, newNames); disabled.reload(); } }
        : { text: 'Those domains were already disabled.' });
    } catch (e) {
      setGridNotice({ text: e.message, error: true });
    }
  };

  const enableSelected = async () => {
    const hosts = pickedHosts();
    const exact = hosts.filter((h) => disabled.names.has(h));
    // A host can be disabled only because a domain above it is. Enabling it here would change nothing.
    const covered = hosts.filter((h) => !disabled.names.has(h) && coveringName(h, disabled.names));
    if (!exact.length) {
      setGridNotice(covered.length
        ? { text: `${covered.join(', ')} ${covered.length === 1 ? 'is' : 'are'} disabled because a domain above ${covered.length === 1 ? 'it is' : 'them are'} disabled. Enable that domain to reach ${covered.length === 1 ? 'it' : 'them'}.` }
        : { text: 'None of the selected domains is disabled.' });
      return;
    }
    try {
      const res = await enableNames(project, exact);
      const done = res.enabled || [];
      setPicked(new Set());
      disabled.reload();
      setGridNotice({
        text: `${done.length} enabled. Scans, re-checks and Nuclei runs can reach ${done.length === 1 ? 'it' : 'them'} again.`
          + (covered.length ? ` ${covered.join(', ')} still ${covered.length === 1 ? 'is' : 'are'} covered by a disabled domain above.` : ''),
        undoLabel: 'Disable again', onUndo: async () => { await disableNames(project, done); disabled.reload(); } });
    } catch (e) {
      setGridNotice({ text: e.message, error: true });
    }
  };

  const loadSaved = () => {
    const q = new URLSearchParams();
    if (project) q.set('project', project);
    authFetch(`/api/views?${q}`).then((r) => r.json())
      .then((d) => setSaved(d.views || [])).catch(() => setSaved([]));
  };
  useEffect(() => { loadSaved(); }, [project]);

  const saveCurrent = async () => {
    const name = saveName.trim();
    if (!name) return;
    const res = await authFetch('/api/views', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name, project, view: 'endpoints',
        state: { filters, search: state.search || '', sort: state.sort,
                 columns: visible },
      }),
    });
    if (res.ok) { setSavePrompt(false); setSaveName(''); loadSaved(); }
  };

  const columnsByKey = useMemo(
    () => Object.fromEntries((catalog.columns || []).map((c) => [c.key, c])), [catalog]);

  const visible = state.columns || catalog.default_visible || [];
  const filters = state.filters || {};
  const page = state.page || 1;
  const pageSize = state.pageSize || 50;

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    const body = {
      run, project,
      // `extraFilters` (e.g. a scoped tab's internal NULL-exclusion trick,
      // see `main.js`'s `CERTIFICATE_FILTERS`) is applied to the query but
      // deliberately excluded from `filters` — never shown as a chip, never
      // pre-filled in the grid's own column filter box, never saved with a
      // view. `filters` spreads LAST so a user's own filter on the same
      // field (e.g. typing a real "expires within 30 days" range on
      // `cert_days_remaining`) overrides rather than gets silently
      // discarded — any real range the user sets already excludes null/
      // no-cert rows on its own, so the scoping still holds either way.
      filters: { ...(extraFilters || {}), ...filters },
      search: state.search || '', sort: state.sort,
      page: byDomain ? 1 : page,
      page_size: byDomain ? GROUP_FETCH_ROWS : pageSize,
      columns: byDomain && !visible.includes('registrable_domain')
        ? [...visible, 'registrable_domain'] : visible,
      with_facets: true,
    };
    store.query(body)
      .then((res) => {
        if (cancelled) return;
        setResult(res);
        if (res.facets) setFacets(res.facets);
      })
      .catch((e) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => { cancelled = true; };
  }, [run, project, JSON.stringify(filters), JSON.stringify(extraFilters),
      state.search, state.sort, page, pageSize, JSON.stringify(visible), byDomain]);

  const setFilter = (key, value) => {
    const next = { ...filters };
    if (value === null || value === undefined || value === ''
        || (Array.isArray(value) && !value.length)) delete next[key];
    else next[key] = value;
    onState({ filters: next, page: 1 });
  };

  const toggleFacet = (key, value) => {
    const col = columnsByKey[key];
    const current = filters[key];
    if (col && col.is_list) {
      const values = new Set((current && current.values) || []);
      values.has(value) ? values.delete(value) : values.add(value);
      setFilter(key, values.size ? { values: [...values], mode: (current && current.mode) || 'any' } : null);
      return;
    }
    const values = new Set((Array.isArray(current) ? current : current ? [current] : []).map(String));
    const text = String(value);
    values.has(text) ? values.delete(text) : values.add(text);
    setFilter(key, values.size ? [...values] : null);
  };

  // Adds a piece to the bar, after whatever is there, ready for Enter.
  const insertIntoBar = (text) => setOmnibox((prev) => {
    const base = (prev || '').trimEnd();
    return base ? `${base} ${text}` : text;
  });

  const applyOmnibox = (text) => {
    const parsed = parseOmnibox(text, columnsByKey);
    onState({ filters: parsed.filters, search: parsed.search, page: 1 });
  };

  const suggestions = suggestFor(omnibox, { columns: catalog.columns, facets, products });
  const productFilter = !!(filters.product && filters.product.length);
  // A "Matched software" column appears only while a product: filter is active.
  const matchColumn = { key: '__matches', label: 'Matched software', group: 'Software',
    type: 'list', filter: '', width: 300, align: 'left',
    description: 'The software rows that made this endpoint match. "scan" is the scan; a date is a re-check.' };
  const shownColumns = [
    ...visible.map((k) => columnsByKey[k]).filter(Boolean),
    ...(productFilter ? [matchColumn] : []),
  ];
  const gridRows = result ? result.rows.map((row) => ({
    ...row,
    __matches: (row.product_matches || []).map((m) => (m.source === 'scan'
      ? `${m.name}${m.version ? ` ${m.version}` : ''} · scan`
      : `${m.name}${m.version ? ` ${m.version}` : ''} · re-check ${String(m.checked_at || '').slice(0, 10)}`)),
  })) : [];
  const coverage = result && result.software_coverage;
  const partialCoverage = !!(coverage && coverage.with_software < coverage.total);
  const chips = describeFilters(filters, columnsByKey);
  const emptySource = new Set(catalog.empty_source_columns || []);

  return html`<div class="view">
    <div class="toolbar query-toolbar">
     <div class="bar-row">
      <span class="bar-tag" title="Type filters and words here, then press Enter">Query Bar</span>
      <span class="omnibox-wrap">
        <input class="input omnibox" placeholder="env:prod no_waf response_class:live_content  — press Enter"
          value=${omnibox} role="combobox" aria-expanded=${barFocus && suggestions.length > 0}
          onFocus=${() => setBarFocus(true)}
          onBlur=${() => { setBarFocus(false); setSuggestIndex(-1); }}
          onInput=${(e) => { setOmnibox(e.target.value); setSuggestIndex(-1); }}
          onKeyDown=${(e) => {
            if (barFocus && suggestions.length) {
              if (e.key === 'ArrowDown') { e.preventDefault(); setSuggestIndex((i) => Math.min(i + 1, suggestions.length - 1)); return; }
              if (e.key === 'ArrowUp') { e.preventDefault(); setSuggestIndex((i) => Math.max(i - 1, -1)); return; }
              if (e.key === 'Escape') { setSuggestIndex(-1); setBarFocus(false); return; }
              if (e.key === 'Enter' && suggestIndex >= 0) {
                e.preventDefault();
                setOmnibox(replaceWord(omnibox, suggestions[suggestIndex].insert));
                setSuggestIndex(-1);
                return;
              }
            }
            if (e.key === 'Enter') applyOmnibox(omnibox);
          }} />
        ${barFocus && suggestions.length ? html`<ul class="suggest" role="listbox">
          ${suggestions.map((s, i) => html`<li role="option" aria-selected=${i === suggestIndex}
              class=${i === suggestIndex ? 'on' : ''}
              onMouseDown=${(e) => { e.preventDefault(); setOmnibox(replaceWord(omnibox, s.insert)); setSuggestIndex(-1); }}>
            <span>${s.label}</span> <span class="subtle" style="font-size:11px">${s.hint}</span>
          </li>`)}
        </ul>` : null}
      </span>
      <button class="btn btn-primary" onClick=${() => applyOmnibox(omnibox)}>Apply</button>
      <button class="btn btn-quiet" aria-expanded=${legendOpen} title="What can I type here?"
        onClick=${() => setLegendOpen((open) => !open)}>${legendOpen ? 'Hide legend' : 'Legend'}</button>
     </div>
     <div class="bar-row bar-row-tools">
      <select class="input bar-views" aria-label="Saved and built-in views" onChange=${(e) => {
        const [kind, id] = e.target.value.split(':');
        if (kind === 'preset') {
          const preset = (catalog.filter_presets || []).find((p) => p.id === id);
          if (preset) { onState({ filters: preset.filters, page: 1 }); setOmnibox(''); }
        } else if (kind === 'saved') {
          const view = saved.find((v) => String(v.id) === id);
          if (view) {
            onState({ ...view.state, page: 1 });
            setOmnibox(view.state.search || '');
            authFetch(`/api/views/${view.id}/used`, { method: 'POST' });
          }
        }
        e.target.value = '';
      }}>
        <option value="">Views…</option>
        ${saved.length ? html`<optgroup label="Saved">
          ${saved.map((v) => html`
            <option value=${`saved:${v.id}`}>${v.name}</option>`)}
        </optgroup>` : null}
        <optgroup label="Built in">
          ${(catalog.filter_presets || []).map((p) => html`
            <option value=${`preset:${p.id}`}>${p.label}</option>`)}
        </optgroup>
      </select>
      <button class="btn btn-quiet" title="Save the current filters, sort, and columns"
        onClick=${() => setSavePrompt(!savePrompt)}>Save view</button>

      <span class="spacer"></span>

      <button class="btn btn-quiet" title=${showFacets ? 'Hide the filter sidebar' : 'Show the filter sidebar'}
        onClick=${() => setShowFacets(!showFacets)}>
        ${showFacets ? '◂ Hide filters' : '▸ Filters'}</button>
      <label class="facet-row" style="width:auto" title="Show each domain as one row, with its hosts underneath">
        <input type="checkbox" checked=${byDomain} onChange=${(e) => setByDomain(e.target.checked)} />
        <span class="label">Group by domain</span>
      </label>
      <button class="btn btn-quiet" onClick=${() => setShowPicker(true)}>
        Columns (${visible.length})</button>
      ${onSaveColumnsDefault ? html`<button class="btn" title="Remember this column
        selection on this browser, so it's what you see next time"
        onClick=${() => {
          onSaveColumnsDefault(visible);
          setColumnsRemembered(true);
          setTimeout(() => setColumnsRemembered(false), 1500);
        }}>${columnsRemembered ? '✓ Remembered' : 'Remember columns'}</button>` : null}
      <details class="menu">
        <summary class="btn btn-quiet">Export ▾</summary>
        <div class="menu-panel" role="menu">
          <button class="menu-item" role="menuitem" onClick=${(e) => { closeMenu(e); store.download(store.exportUrl({
            run, project, filters, search: state.search, sort: state.sort, columns: visible,
          }, 'csv'), 'endpoints.csv'); }}>CSV, this filter</button>
          <button class="menu-item" role="menuitem" title="One host per line, for other tools (nmap, ffuf, a spreadsheet)"
            onClick=${(e) => { closeMenu(e); store.download(store.exportUrl({
              run, project, filters, search: state.search, sort: state.sort, columns: visible,
            }, 'txt'), 'hosts.txt'); }}>Host list (.txt), this filter</button>
          <button class="menu-item" role="menuitem" title="Multi-sheet workbook of this run, honouring the filter"
            onClick=${(e) => { closeMenu(e); store.download(workbookUrl({ run, project, filters, search: state.search,
                             sort: state.sort, columns: visible }), 'workbook.xlsx'); }}>Excel workbook</button>
          <button class="menu-item" role="menuitem"
            onClick=${(e) => { closeMenu(e); copyHosts(result); }}>Copy hosts</button>
        </div>
      </details>
     </div>
    </div>

    ${savePrompt ? html`<div class="toolbar" style="padding-top:6px">
      <input class="input" style="min-width:240px" autofocus
        placeholder="Name this view" value=${saveName}
        onInput=${(e) => setSaveName(e.target.value)}
        onKeyDown=${(e) => { if (e.key === 'Enter') saveCurrent(); }} />
      <button class="btn btn-primary" onClick=${saveCurrent}>Save</button>
      <button class="btn" onClick=${() => setSavePrompt(false)}>Cancel</button>
      <span class="subtle" style="font-size:11px">
        Stored on the server, so it survives a different browser.</span>
      ${saved.map((v) => html`<span class="chip removable"
        title="Click to delete"
        onClick=${async () => {
          await authFetch(`/api/views/${v.id}`, { method: 'DELETE' });
          loadSaved();
        }}>${v.name} ✕</span>`)}
    </div>` : null}

    ${chips.length ? html`<div class="toolbar" style="padding-top:6px;padding-bottom:6px">
      <span class="muted" style="font-size:11px">Active:</span>
      ${chips.map((chip) => html`
        <span class="chip removable" onClick=${() => setFilter(chip.key, null)}
          title="Click to remove">${chip.text} ✕</span>`)}
      <button class="btn btn-sm" onClick=${() => {
        onState({ filters: {}, search: '', page: 1 }); setOmnibox('');
      }}>Clear all</button>
    </div>` : null}

    ${legendOpen ? html`<${QueryLegend} columns=${catalog.columns} groups=${catalog.groups}
      onInsert=${insertIntoBar} onClose=${() => setLegendOpen(false)} />` : null}

    ${emptySource.size ? html`<div class="toolbar" style="padding-top:4px;padding-bottom:4px">
      <span class="subtle" style="font-size:11px">
        ${emptySource.size} httpx column(s) were entirely empty in this run and are
        hidden. See Coverage for the recommended flags.
      </span>
    </div>` : null}

    ${picked.size ? html`<div class="toolbar" style="padding-top:4px;padding-bottom:4px">
      <strong>${picked.size} selected</strong>
      ${edition.pro ? html`<button class="btn btn-sm" onClick=${() => setRecheckOpen(true)}>Re-check…</button>` : null}
      <button class="btn btn-sm" title="Nothing is sent to these domains or their subdomains while they are disabled"
        onClick=${disableSelected}>Disable domains</button>
      <button class="btn btn-sm" onClick=${enableSelected}>Enable domains</button>
      <button class="btn btn-sm" onClick=${() => setPicked(new Set())}>Clear selection</button>
      <span class="subtle" style="font-size:11px">Re-checks ask more of these endpoints.
        Nothing new is discovered. ${pickedHosts().filter((h) => disabled.names.has(h)).length} of
        ${pickedHosts().length} domain(s) in the selection are disabled.</span>
    </div>` : null}
    ${gridNotice ? html`<div style="padding:0 16px"><${Notice} notice=${gridNotice}
      onClose=${() => setGridNotice(null)} /></div>` : null}
    ${result && result.rows.some((r) => isDisabledHost(r.host, disabled.names)) ? html`<div class="toolbar"
      style="padding-top:4px;padding-bottom:4px"><span class="subtle" style="font-size:11px">
        Rows marked <span class="chip" data-state="warn">disabled</span> are on disabled domains: nothing is
        sent to them. Select rows and use Enable domains to reach them again.</span></div>` : null}

    ${partialCoverage ? html`<div class="banner warn" style="margin:8px 16px">
      Only ${coverage.with_software} of ${coverage.total} endpoints in this run have software
      evidence. The rest cannot match a <code>product:</code> search. A negated search
      (<code>product:!NAME</code>) includes them, because they have no software at all. To fill
      them in, re-scan with the software options, or re-check these endpoints.
    </div>` : null}

    ${aiOn ? html`<div class="toolbar ai-toolbar">
     <div class="bar-row">
      <span class="bar-tag bar-tag-ai" title="Describe what you want in ordinary words"><${AiIcon} size=${12} /> AI-Powered Search Bar</span>
      <input class="input" style="min-width:380px" placeholder="Ask in plain words, e.g. Apache hosts with certificates expiring this month"
        value=${askText} onInput=${(e) => setAskText(e.target.value)}
        onKeyDown=${(e) => { if (e.key === 'Enter' && !askBusy) askNow(); }} />
      <button class="btn btn-ai" disabled=${askBusy || askText.trim().length < 3} onClick=${() => askNow()}><${AiIcon} /> ${askBusy ? 'Asking…' : 'Ask'}</button>
      ${askUndo ? html`<button class="btn btn-sm btn-quiet" onClick=${() => undoAsk()}>Undo the question</button>` : null}
      ${askNote ? html`<span class="subtle ai-note">${askNote}</span>` : null}
     </div>
    </div>` : null}

    <div class="main">
      ${showFacets ? html`<${Facets} catalog=${catalog.columns} facets=${facets} filters=${filters}
        onToggle=${toggleFacet}
        onClear=${() => { onState({ filters: {}, search: '', page: 1 }); setOmnibox(''); }}
        onCollapse=${() => setShowFacets(false)} />`
        : html`<button class="btn btn-sm" title="Show the filter sidebar"
            onClick=${() => setShowFacets(true)}
            style="align-self:flex-start;margin-right:var(--space-2);padding:5px 7px">▸</button>`}

      <div class="view">
        ${error ? html`<div class="banner error">${error}</div>` : null}
        ${loading && !result ? html`<div class="loading">Loading…</div>` : null}
        ${result ? html`<${DataGrid}
          columns=${shownColumns} rows=${gridRows} sort=${state.sort}
          filters=${filters} facets=${facets}
          onSort=${(s) => onState({ sort: s })}
          onFilter=${setFilter}
          onRow=${(row) => setDrawerKey(row.endpoint_key)} scrollRef=${gridWrapRef}
          selected=${picked} onPick=${togglePick} onPickAll=${pickAll}
          disabledNames=${disabled.names} groupBy=${byDomain ? 'registrable_domain' : null}
          groupChips=${byDomain ? (name) => emailChips(emailByDomain[name]) : null} />` : null}

        ${result ? html`<div class="pager">
          <span class="muted">
            Showing ${num(result.rows.length)} of ${num(result.total)} matching
            ${byDomain ? ` · grouped by domain, up to ${num(GROUP_FETCH_ROWS)} rows` : ''}
            ${loading ? ' — updating…' : ''}
          </span>
          <span class="spacer"></span>
          <select class="input" value=${String(pageSize)}
            onChange=${(e) => onState({ pageSize: Number(e.target.value), page: 1 })}>
            ${[10, 25, 50].map((n) => html`<option value=${n}>${n} / page</option>`)}
          </select>
          <button class="btn btn-sm" disabled=${page <= 1}
            onClick=${() => onState({ page: page - 1 })}>Prev</button>
          <span class="muted">${page} / ${result.pages}</span>
          <button class="btn btn-sm" disabled=${page >= result.pages}
            onClick=${() => onState({ page: page + 1 })}>Next</button>
          <span class="spacer"></span>
          <button class="btn btn-sm" title="Scroll the table left"
            onClick=${() => gridWrapRef.current
              && gridWrapRef.current.scrollBy({ left: -400, behavior: 'smooth' })}>◀</button>
          <button class="btn btn-sm" title="Scroll the table right"
            onClick=${() => gridWrapRef.current
              && gridWrapRef.current.scrollBy({ left: 400, behavior: 'smooth' })}>▶</button>
        </div>` : null}
      </div>
    </div>

    ${recheckOpen ? html`<div class="drawer-backdrop" onClick=${() => setRecheckOpen(false)}>
      <div class="drawer" style="width:min(640px,100vw)" onClick=${(e) => e.stopPropagation()}>
        <div class="drawer-head">
          <strong>Re-check ${picked.size} endpoint${picked.size === 1 ? '' : 's'}</strong>
          <span class="spacer"></span>
          <button class="btn btn-sm" onClick=${() => setRecheckOpen(false)}>Close</button>
        </div>
        <div class="drawer-body">
          ${edition.pro ? html`<${edition.pro.RecheckPanel} endpointKeys=${[...picked]} project=${project} run=${run} />` : null}
        </div>
      </div>
    </div>` : null}
    ${drawerKey ? html`<${Drawer} endpointKey=${drawerKey} run=${run} project=${project}
      onClose=${() => setDrawerKey(null)} />` : null}
    ${showPicker ? html`<${ColumnPicker} catalog=${catalog.columns} groups=${catalog.groups}
      visible=${visible} presets=${catalog.presets}
      onChange=${(cols) => onState({ columns: cols })}
      onClose=${() => setShowPicker(false)} />` : null}
  </div>`;
}

function copyHosts(result) {
  if (!result) return;
  const hosts = [...new Set(result.rows.map((r) => r.host_display || r.host))];
  navigator.clipboard.writeText(hosts.join('\n'));
}

// Restricts a full catalog down to one category's fields — Facets, the
// omnibox's field-name parsing, and the Columns picker's "add back" list all
// read from `catalog.columns`, so trimming it here is what makes a scoped
// tab's search/filter surface actually scoped, not just its default column
// set. `presets`/`filter_presets` are dropped rather than filtered: they are
// column-set/filter shortcuts built for the full "All Assets" catalog and can
// reference fields outside a category's scope.
function scopeCatalog(catalog, keys, excludeKeys) {
  const excluded = new Set(excludeKeys || []);
  // `null` means "no restriction" — the Summary leaderboard's "All" chip
  // wants the full, unscoped catalog (every column, every preset), not a
  // category subset. `excludeKeys` still applies on top of that: a handful
  // of columns (e.g. `top_finding`) can be dropped everywhere — the table,
  // the Columns picker, Facets — without narrowing the rest of the catalog.
  if (!keys) {
    if (!excluded.size) return catalog;
    return {
      ...catalog,
      columns: (catalog.columns || []).filter((c) => !excluded.has(c.key)),
      default_visible: (catalog.default_visible || []).filter((k) => !excluded.has(k)),
      empty_source_columns: (catalog.empty_source_columns || []).filter((k) => !excluded.has(k)),
    };
  }
  const allowed = new Set(keys.filter((k) => !excluded.has(k)));
  return {
    ...catalog,
    columns: (catalog.columns || []).filter((c) => allowed.has(c.key)),
    default_visible: (catalog.default_visible || []).filter((k) => allowed.has(k)),
    presets: [],
    filter_presets: [],
    empty_source_columns: (catalog.empty_source_columns || []).filter((k) => allowed.has(k)),
  };
}

// `eaglescope:columns:<persistKey>` — a per-browser remembered column
// selection. Deliberately localStorage, not the server-side "Save view"
// feature just below it: that one names, stores, and shares a full
// filter+sort+column snapshot per project; this is the lighter "just
// remember which columns I like" preference, per person, that applies the
// moment the tab is opened rather than requiring a pick from the Views menu.
function loadPersistedColumns(persistKey) {
  if (!persistKey) return null;
  try {
    const raw = localStorage.getItem(`eaglescope:columns:${persistKey}`);
    const parsed = raw && JSON.parse(raw);
    return Array.isArray(parsed) && parsed.length ? parsed : null;
  } catch { return null; }
}

function savePersistedColumns(persistKey, columns) {
  if (!persistKey) return;
  localStorage.setItem(`eaglescope:columns:${persistKey}`, JSON.stringify(columns));
}

// `EndpointsView` with its own private state and a restricted catalog —
// "All Assets" is the master table; each of these is that same table
// pre-scoped to one category's columns, filters, and (via `defaultFilters`)
// rows. State resets to the given defaults each time the tab is mounted,
// same lifecycle every other non-`endpoints` tab already has, so switching
// tabs never leaks one category's filters/columns into another.
export function ScopedEndpointsView({ run, project, catalog, columnKeys, excludeKeys,
                                     defaultColumns, defaultFilters, hiddenFilters,
                                     defaultSort, persistKey }) {
  const scoped = useMemo(() => scopeCatalog(catalog, columnKeys, excludeKeys),
    [catalog, columnKeys, excludeKeys]);
  const [state, setState] = useState({
    columns: loadPersistedColumns(persistKey) || defaultColumns,
    filters: defaultFilters || {}, sort: defaultSort,
  });
  const onState = (patch) => setState((prev) => ({ ...prev, ...patch }));
  return html`<${EndpointsView} run=${run} project=${project} catalog=${scoped}
    state=${state} onState=${onState} extraFilters=${hiddenFilters}
    onSaveColumnsDefault=${persistKey
      ? (cols) => savePersistedColumns(persistKey, cols) : null} />`;
}

// ── Hosts ───────────────────────────────────────────────────────────────────

export function HostsView({ run, project, onNavigate }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState('');

  useEffect(() => {
    store.hosts(run, project).then(setData).catch((e) => setError(e.message));
  }, [run, project]);

  if (error) return html`<div class="view-scroll"><div class="banner error">${error}</div></div>`;
  if (!data) return html`<div class="loading">Loading…</div>`;

  const needle = search.toLowerCase();
  const hosts = (data.hosts || []).filter((hst) => !needle || hst.host.includes(needle));

  return html`<div class="view">
    <div class="toolbar">
      <input class="input" style="min-width:260px" placeholder="Find a host…"
        value=${search} onInput=${(e) => setSearch(e.target.value)} />
      <span class="muted">${num(hosts.length)} hosts</span>
    </div>
    <div class="grid-wrap">
      <table class="grid">
        <thead><tr>
          <th>Host</th><th>Env</th><th>Zone</th>
          <th class="right">Ports</th><th class="right">Serving</th>
          <th class="right">Real</th><th>Provider</th><th>CDN</th>
          <th>Flags</th><th class="right">IPs</th><th class="right">Apps</th>
        </tr></thead>
        <tbody>
          ${hosts.map((hst) => html`<tr key=${hst.host}
            onClick=${() => onNavigate('exec', { filters: { host: [hst.host] } })}
            style="cursor:pointer">
            <td>${hst.host_display || hst.host}</td>
            <td>${hst.env}</td>
            <td class="subtle">${hst.zone}</td>
            <td class="cell-num">${hst.port_count}</td>
            <td class="cell-num">${hst.serving_port_count}</td>
            <td class="cell-num">${hst.real_port_count}</td>
            <td>${hst.hosting_provider || html`<span class="subtle">—</span>`}</td>
            <td>${hst.cdn_name || html`<span class="subtle">none</span>`}</td>
            <td><span class="chip-list">
              ${hst.origin_exposed
                && html`<span class="chip" data-state="bad">▲ direct</span>`}
              ${hst.cdn_bypass_candidate
                && html`<span class="chip" data-state="bad">▲ WAF bypassable</span>`}
              ${hst.no_waf_count > 0
                && html`<span class="chip" data-state="warn">▲ ${hst.no_waf_count} no WAF</span>`}
              ${hst.has_mgmt_surface
                && html`<span class="chip" data-state="bad">▲ mgmt</span>`}
              ${hst.has_auth_surface
                && html`<span class="chip" data-state="good">🔒 auth</span>`}
              ${hst.origin_health && hst.origin_health !== 'ok'
                && html`<span class="chip" data-state="bad">▲ ${hst.origin_health}</span>`}
            </span></td>
            <td class="cell-num">${hst.distinct_ip_count}</td>
            <td class="cell-num">${hst.service_diversity}</td>
          </tr>`)}
        </tbody>
      </table>
    </div>
  </div>`;
}

// ── Coverage / data quality ─────────────────────────────────────────────────

export function CoverageView({ run, project }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    store.quality(run, project).then(setData).catch((e) => setError(e.message));
  }, [run, project]);

  if (error) return html`<div class="view-scroll"><div class="banner error">${error}</div></div>`;
  if (!data) return html`<div class="loading">Loading…</div>`;

  const columns = data.columns || [];
  const empty = data.empty_columns || [];

  return html`<div class="view-scroll">
    <div class="card" style="margin-bottom:var(--space-4)">
      <h3>Why some columns are blank</h3>
      <p style="margin-top:0">
        ${empty.length} of ${columns.length} httpx columns were entirely empty in
        this run. That is a function of the flags the scan used, not missing data
        in eaglescope — the columns stay defined and will populate automatically
        when a richer scan is ingested.
      </p>
    </div>

    ${(data.suggestions || []).length ? html`<div class="card" style="margin-bottom:var(--space-4)">
      <h3>What each extra flag would unlock</h3>
      <table class="plain">
        <thead><tr><th>Flag</th><th>Unlocks</th></tr></thead>
        <tbody>${data.suggestions.map((s) => html`<tr>
          <td><code>${s.flag}</code></td><td>${s.unlocks}</td>
        </tr>`)}</tbody>
      </table>
    </div>` : null}

    <div class="card" style="margin-bottom:var(--space-4)">
      <h3>Duplicate probes within this scan</h3>
      <p style="margin-top:0" class="muted">
        httpx re-probed some endpoints seconds apart. Those rows are collapsed to
        one record per host and port, keeping the latest observation but taking
        the union of DNS records — the last probe alone undersamples a
        round-robin set, which would then show up as a false "IP changed" next
        run.
      </p>
      <dl class="kv">
        <dt>Endpoints with repeat probes</dt><dd>${num(data.collapsed_groups)}</dd>
        <dt>Duplicate rows removed</dt><dd>${num(data.collapsed_extra_rows)}</dd>
        <dt>Probes that disagreed</dt><dd>${num(data.inconsistent_endpoints)}</dd>
      </dl>
    </div>

    <div class="card">
      <h3>Fill rate by source column</h3>
      <div class="scroll-x"><table class="plain">
        <thead><tr><th>Column</th><th>Fill</th><th class="right">Non-empty</th>
          <th>Example value</th></tr></thead>
        <tbody>
          ${columns.map((c) => html`<tr>
            <td><code>${c.column_name}</code></td>
            <td style="min-width:120px">
              <div class="fill-bar"><span style=${`width:${c.fill_pct}%`}></span></div>
            </td>
            <td class="num right">${num(c.non_empty)}
              <span class="subtle">${c.fill_pct}%</span></td>
            <td class="subtle" style="max-width:340px;overflow:hidden;
                       text-overflow:ellipsis;white-space:nowrap">
              ${c.sample || '—'}</td>
          </tr>`)}
        </tbody>
      </table></div>
    </div>
  </div>`;
}

// ── Runs and upload ─────────────────────────────────────────────────────────

export function RunsView({ projects, project, onSelect, onProjectsChanged,
                           onIngested }) {
  const [runs, setRuns] = useState(null);
  const [showArchived, setShowArchived] = useState(false);
  const [archiveError, setArchiveError] = useState(null);

  const refresh = () => store.runs(project || undefined, showArchived)
    .then(setRuns).catch(() => setRuns([]));
  useEffect(() => { refresh(); }, [project, showArchived]);

  const archive = async (run, on) => {
    setArchiveError(null);
    try {
      await store.archiveRun(run.id, on);
      refresh();
    } catch (e) {
      setArchiveError(e.message);
    }
  };

  const changed = () => { refresh(); onProjectsChanged && onProjectsChanged(); };

  return html`<div class="view-scroll">
    ${SNAP
      // Read-only export: `fetch` is shimmed, so a project chooser and a
      // dropzone would look live and silently do nothing. Same reason the
      // delete controls are hidden.
      ? html`<div class="card" style="margin-bottom:var(--space-4)">
          <h3>Offline export</h3>
          <p class="subtle" style="margin:0">
            This is a snapshot of one scan. Adding scans, creating projects, and
            deleting data need the live application.
          </p>
        </div>`
      : html`<div>
        <div class="card" style="margin-bottom:var(--space-4)">
          <${CardTitle} topic="runs.projects">Project<//>
          <p class="subtle" style="margin:0 0 10px">
            Scans are compared within a project, never across them. A scan run
            below goes into whichever project is selected here.
          </p>
          <${ProjectChooser} projects=${projects} value=${project}
            onSelect=${onSelect}
            onCreated=${(made) => {
              onProjectsChanged && onProjectsChanged();
              onSelect && onSelect(made.slug);
            }}
            onDeleted=${() => { refresh(); onProjectsChanged && onProjectsChanged(); }} />
        </div>

        <${ScanPanel} project=${project} onIngested=${() => {
          refresh(); onIngested && onIngested();
        }} />

        ${edition.pro ? html`<${edition.pro.SchedulePanel} project=${project} />` : null}
      </div>`}

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:var(--space-2)">
        <h3 style="margin:0">Scans in this project</h3>
        <label class="subtle" style="display:flex;gap:6px;align-items:center">
          <input type="checkbox" checked=${showArchived} onChange=${(e) => setShowArchived(e.target.checked)} />
          Show only archived</label>
      </div>
      ${archiveError ? html`<div class="banner error" style="margin-top:var(--space-2)">${archiveError}</div>` : null}
      ${!runs ? html`<div class="loading">Loading…</div>` : null}
      ${runs && !runs.length
        ? html`<p class="subtle">Nothing ingested into this project yet.</p>`
        : null}
      ${runs && runs.length ? html`<div class="scroll-x"><table class="plain">
        <thead><tr><th>Run</th><th>Label</th><th>Kind</th><th>Scan window</th>
          <th class="right">Rows</th><th class="right">Endpoints</th>
          <th class="right">Hosts</th><th>Flags</th><th></th></tr></thead>
        <tbody>${runs.map((r) => html`<tr>
          <td><code>${r.run_key}</code></td>
          <td>${r.label || '—'}</td>
          <td>${r.run_kind}</td>
          <td class="subtle nowrap">${when(r.started_at)}</td>
          <td class="num right">${num(r.row_count)}</td>
          <td class="num right">${num(r.endpoint_count)}</td>
          <td class="num right">${num(r.host_count)}</td>
          <td><span class="chip-list">
            ${Boolean(r.is_baseline) && html`<span class="chip" data-state="info">baseline</span>`}
            ${Boolean(r.incomplete) && html`<span class="chip" data-state="warn">▲ incomplete</span>`}
            ${Boolean(r.duplicate_of) && html`<span class="chip" data-state="neutral">duplicate</span>`}
            ${r.archived_at && html`<span class="chip" data-state="neutral">archived</span>`}
          </span></td>
          <td class="right">
            <button class="btn" onClick=${() => archive(r, !r.archived_at)}>${r.archived_at ? 'Unarchive' : 'Archive'}</button>
            <${DeleteRunButton} run=${r} onDeleted=${changed} />
          </td>
        </tr>`)}</tbody>
      </table></div>` : null}
      ${runs && runs.length > 1 ? html`<p class="subtle" style="margin:10px 0 0">
        Deleting a scan leaves the stored diffs on later scans as they were, rather
        than silently rewriting history you have already read. Run${' '}
        <code>eaglescope reindex</code> to rebuild them.
      </p>` : null}
    </div>

    ${SNAP ? null : html`<${DisabledCard} project=${project} />`}
    <${NotifyCard} project=${project} />
    <${DangerZone} onChanged=${changed} />
  </div>`;
}


// Domains and addresses the project must not touch. A disabled domain covers its
// subdomains. Nothing is sent to it: no scan, schedule, re-check or Nuclei run. Its
// stored results stay. Enabling it again lets scans reach it.
function DisabledCard({ project }) {
  const [items, setItems] = useState(null);
  const [text, setText] = useState('');
  const [picked, setPicked] = useState(() => new Set());
  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(false);
  const disabled = useDisabledNames(project);

  const load = () => store.disabledList(project)
    .then((r) => { setItems(r.disabled || []); disabled.reload(); })
    .catch((e) => setNotice({ text: e.message, error: true }));
  useEffect(() => { setItems(null); setPicked(new Set()); if (project) load(); }, [project]);

  const fail = (e) => setNotice({ text: e.message, error: true });

  // Typing a list: one name per line, or separated by commas, spaces or semicolons.
  const add = async () => {
    const values = text.split(/[\s,;]+/).map((v) => v.trim()).filter(Boolean);
    if (!values.length) return;
    setBusy(true); setNotice(null);
    try {
      const res = await disableNames(project, values);
      setText('');
      const bad = (res.invalid || []).map((x) => `${x.value} (${x.reason})`);
      const newNames = res.added || [];
      setNotice({
        text: `${newNames.length} disabled.${bad.length ? ' Not added: ' + bad.join('; ') : ''}`,
        undoLabel: newNames.length ? 'Undo' : undefined,
        onUndo: newNames.length ? async () => { await enableNames(project, newNames); load(); } : undefined,
      });
      load();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  // Enable one or more names from the list. Undo disables them again.
  const enableList = async (values) => {
    if (!values.length) return;
    setBusy(true); setNotice(null);
    try {
      const res = await enableNames(project, values);
      const done = res.enabled || [];
      setPicked(new Set());
      setNotice({
        text: `${done.length} enabled. Scans can reach ${done.length === 1 ? 'it' : 'them'} again.`
          + (res.missing && res.missing.length ? ` Not disabled: ${res.missing.join(', ')}.` : ''),
        undoLabel: done.length ? 'Disable again' : undefined,
        onUndo: done.length ? async () => { await disableNames(project, done); load(); } : undefined,
      });
      load();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const togglePick = (value) => setPicked((prev) => {
    const next = new Set(prev);
    if (next.has(value)) next.delete(value); else next.add(value);
    return next;
  });
  const allPicked = !!items && items.length > 0 && items.every((d) => picked.has(d.value));
  const toggleAll = () => setPicked(allPicked ? new Set() : new Set(items.map((d) => d.value)));

  return html`<div class="card" style="margin-bottom:var(--space-4)">
    <${CardTitle} topic="runs.disabled">Disabled domains<//>
    <p class="subtle" style="margin:0 0 10px;max-width:760px">
      Type a domain or an address to disable it. A disabled domain also covers its subdomains. Nothing is sent to it
      while it is disabled: no scan, scheduled scan, re-check or Nuclei run. Results found earlier stay. Enable it
      again when you need it. A domain you remove from the scan's targets, or delete from a run, comes back on the next
      scan unless you disable it here.
    </p>
    <div style="display:flex;gap:var(--space-2);align-items:flex-start;flex-wrap:wrap">
      <textarea class="input" rows="2" placeholder="one per line, or separated by commas" value=${text}
        onInput=${(e) => setText(e.target.value)} style="min-width:320px"></textarea>
      <button class="btn btn-primary" disabled=${busy || !text.trim()} onClick=${add}>Disable</button>
    </div>
    <div style="margin-top:var(--space-2)"><${Notice} notice=${notice} onClose=${() => setNotice(null)} /></div>
    ${!items ? null : items.length === 0
      ? html`<p class="subtle" style="margin-top:var(--space-3)">Nothing is disabled in this project.</p>`
      : html`<div style="display:flex;gap:var(--space-2);align-items:center;margin-top:var(--space-3);flex-wrap:wrap">
          <label class="subtle"><input type="checkbox" checked=${allPicked} onChange=${toggleAll} />
            Select all ${items.length}</label>
          <span class="subtle">${picked.size} selected</span>
          <button class="btn btn-sm" disabled=${busy || picked.size === 0}
            onClick=${() => enableList([...picked])}>Enable selected</button>
          <button class="btn btn-sm" disabled=${busy || items.length === 0}
            onClick=${() => enableList(items.map((d) => d.value))}>Enable all</button>
        </div>
        <table class="plain" style="margin-top:var(--space-2)"><thead><tr>
          <th></th><th>Disabled</th><th>By</th><th>Since</th><th></th></tr></thead><tbody>
          ${items.map((d) => html`<tr key=${d.value}>
            <td><input type="checkbox" checked=${picked.has(d.value)} aria-label=${`Select ${d.value}`}
              onChange=${() => togglePick(d.value)} /></td>
            <td><code>${d.value}</code></td><td>${d.disabled_by}</td><td class="subtle">${when(d.disabled_at)}</td>
            <td class="right"><button class="btn" disabled=${busy} onClick=${() => enableList([d.value])}>Enable</button></td></tr>`)}
        </tbody></table>`}
  </div>`;
}

/** Workbook export URL, carrying the active filter so the file matches the view. */
function workbookUrl({ run, project, filters, search, sort, columns }) {
  const params = new URLSearchParams();
  if (run) params.set('run', run);
  if (project) params.set('project', project);
  if (search) params.set('q', search);
  if (sort) params.set('sort', sort);
  if (filters && Object.keys(filters).length) {
    params.set('filters', JSON.stringify(filters));
  }
  if (columns) params.set('columns', columns.join(','));
  return `/api/export/workbook?${params}`;
}
