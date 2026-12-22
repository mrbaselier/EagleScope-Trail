// Row detail drawer.
//
// Every source column is shown on the Raw tab, including the empty ones, so the
// drawer is always the ground truth even when the grid hides a column.

import { h } from 'preact';
import { Boundary } from './boundary.js';
import { coveringName, disableNames, enableNames, hostOnly, Notice, useDisabledNames } from './disable.js';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { store } from './store.js';
import { edition } from './edition.js';
import { ScoreTrace, SeverityChip } from './risk.js';
import { EndpointHistory } from './history.js';
import { bytes, ms, originHealthMeta, responseClassMeta, titleCase, when } from './lib.js';

const html = htm.bind(h);

const TABS = [
  ['overview', 'Overview'],
  // Only when the AI assistant is on (Pro). See Drawer below.
  ['validate', 'Validate finding'],
  ['score', 'Why this score'],
  ['dns', 'DNS & edge'],
  ['tech', 'Technology'],
  ['history', 'History'],
  ['related', 'Related'],
  ['raw', 'Raw record'],
];

function Row({ label, children }) {
  if (children === null || children === undefined || children === '') return null;
  return html`<dt>${label}</dt><dd>${children}</dd>`;
}

function Chips({ items }) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return html`<span class="subtle">—</span>`;
  return html`<span class="chip-list">
    ${list.map((item) => html`<span class="chip">${String(item)}</span>`)}
  </span>`;
}

export function Drawer({ endpointKey, run, project, onClose }) {
  const [data, setData] = useState(null);
  const [tab, setTab] = useState('overview');
  const [error, setError] = useState(null);
  // The Validate finding tab needs the AI assistant on. The browser asks once per drawer.
  const [aiOn, setAiOn] = useState(false);
  useEffect(() => {
    if (!edition.pro) return;
    edition.pro.proApi.aiStatus().then((d) => setAiOn(!!d.enabled)).catch(() => setAiOn(false));
  }, []);
  const tabs = TABS.filter(([id]) => id !== 'validate' || (aiOn && edition.pro));
  useEffect(() => { if (tab === 'validate' && !(aiOn && edition.pro)) setTab('overview'); }, [aiOn, tab]);

  const reload = () => store.endpoint(endpointKey, run, project)
    .then(setData)
    .catch((e) => setError(e.message));

  useEffect(() => {
    setData(null);
    setError(null);
    reload();
  }, [endpointKey, run, project]);

  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const ep = data && data.endpoint;
  const lists = (ep && ep.lists) || {};
  const disabled = useDisabledNames(project);
  const [notice, setNotice] = useState(null);

  // Disable or enable this endpoint's domain. The result is shown here with an Undo;
  // nothing is asked in a browser dialog, because the step can be undone.
  const toggleHost = async () => {
    if (!ep || !project) return;
    const host = hostOnly(ep.host);
    const exact = disabled.names.has(host);
    try {
      if (exact) {
        await enableNames(project, [host]);
        disabled.reload();
        setNotice({ text: `${host} enabled. Scans, re-checks and Nuclei runs can reach it again.`,
          undoLabel: 'Disable again', onUndo: async () => { await disableNames(project, [host]); disabled.reload(); } });
      } else {
        const res = await disableNames(project, [host]);
        disabled.reload();
        const added = res.added || [];
        setNotice(added.length
          ? { text: `${host} disabled. Nothing is sent to it or its subdomains until you enable it again.`,
            undoLabel: 'Undo', onUndo: async () => { await enableNames(project, added); disabled.reload(); } }
          : { text: `${host} was already disabled.` });
      }
    } catch (e) {
      setNotice({ text: e.message, error: true });
    }
  };
  const covering = ep ? coveringName(ep.host, disabled.names) : null;
  const hostState = ep && project ? {
    exact: !!covering && covering === hostOnly(ep.host),
    covering,
    onToggle: toggleHost,
  } : null;

  return html`<div class="drawer-backdrop" onClick=${onClose}>
    <div class="drawer" onClick=${(e) => e.stopPropagation()}>
      <div class="drawer-head">
        <span class="drawer-title">${endpointKey}</span>
        <span class="spacer"></span>
        ${ep && html`<a class="btn btn-sm"
          href=${ep.final_url || `${ep.scheme}://${ep.host_display || ep.host}:${ep.port}`}
          target="_blank" rel="noreferrer noopener"
          title=${ep.final_url
            ? 'Opens where this endpoint actually redirects to'
            : 'Opens the host root — no redirect was recorded for this endpoint'}>
          Open ↗</a>`}
        ${ep && html`<button class="btn btn-sm" onClick=${() => copyCurl(ep)}>
          Copy curl</button>`}
        <button class="btn btn-sm" onClick=${onClose}>Close</button>
      </div>

      <div class="drawer-tabs">
        ${tabs.map(([id, label]) => html`
          <button class="tab" aria-current=${tab === id ? 'page' : null}
            onClick=${() => setTab(id)}>${label}</button>`)}
      </div>

      <div class="drawer-body">
        <${Notice} notice=${notice} onClose=${() => setNotice(null)} />
        ${error && html`<div class="banner error">${error}</div>`}
        ${!data && !error && html`<div class="loading">Loading…</div>`}
        <${Boundary} resetKey=${tab} label="This tab" onGiveUp=${onClose}>
        ${ep && tab === 'overview' && html`<${Overview} ep=${ep} hostState=${hostState} />`}
        ${ep && tab === 'validate' && html`<${ValidateTab} endpointKey=${endpointKey}
          run=${run} project=${project} />`}
        ${ep && tab === 'score' && html`<${ScoreTrace}
          endpointKey=${endpointKey} run=${run} project=${project} />`}
        ${ep && tab === 'dns' && html`<${Dns} ep=${ep} lists=${lists} />`}
        ${ep && tab === 'tech' && html`<${Tech} ep=${ep} lists=${lists}
          data=${data} endpointKey=${endpointKey} run=${run} project=${project}
          onRecheck=${reload} />`}
        ${ep && tab === 'history' && html`<${EndpointHistory}
          endpointKey=${endpointKey} run=${run} project=${project} />`}
        ${ep && tab === 'related' && html`<${Related} data=${data} />`}
        ${ep && tab === 'raw' && html`<${Raw} ep=${ep} />`}
        <//>
      </div>
    </div>
  </div>`;
}

// Validate finding: an AI explanation of the score, and read-only commands to check it. The AI
// is asked only when the person presses the button. What it receives is shown under the answer.
function ValidateTab({ endpointKey, run, project }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { setResult(null); setError(null); }, [endpointKey, run, project]);

  const ask = () => {
    setBusy(true);
    setError(null);
    edition.pro.proApi.validateScore(endpointKey, run, project)
      .then((d) => (d.error ? setError(d.error) : setResult(d)))
      .catch((e) => setError(e.message))
      .finally(() => setBusy(false));
  };

  return html`<div>
    <p class="subtle" style="margin-top:0">
      A plain-language explanation of this score, and the commands to check it yourself.
      The AI is asked only when you press the button.
    </p>
    ${!result ? html`<button class="btn btn-primary" disabled=${busy} onClick=${ask}>
      ${busy ? 'Asking…' : 'Explain this score'}</button>` : null}
    ${error ? html`<div class="banner error" style="margin-top:var(--space-3)">${error}</div>` : null}
    ${result ? html`<div>
      <p style="white-space:pre-wrap;margin-top:var(--space-3)">${result.text}</p>
      <h4 style="margin:var(--space-4) 0 4px">Check it yourself</h4>
      <p class="subtle" style="margin-top:0">
        Run these on your own machine. Each one only reads; none changes anything on the target.
      </p>
      <ul style="padding-left:18px">
        ${result.commands.map((c) => html`<li style="margin-bottom:var(--space-2)">
          <div>${c.label}</div>
          <pre style="white-space:pre-wrap;word-break:break-all"><code>${c.command}</code></pre>
        </li>`)}
      </ul>
      <details style="margin-top:var(--space-3)">
        <summary>What was sent to ${result.provider} (${result.model})</summary>
        <pre style="white-space:pre-wrap">${JSON.stringify(result.sent, null, 2)}</pre>
        <p class="subtle">Not sent: the host name, its address, the page title, and any response content.</p>
      </details>
      <button class="btn btn-quiet" style="margin-top:var(--space-3)" onClick=${() => setResult(null)}>
        Clear</button>
    </div>` : null}
    <${RecordVerdict} endpointKey=${endpointKey} run=${run} project=${project} />
  </div>`;
}

const VERDICT_LABEL = {
  confirmed: { text: 'Confirmed', state: 'bad' },
  not_reproduced: { text: 'Not reproduced', state: 'good' },
  inconclusive: { text: 'Inconclusive', state: 'warn' },
};

// Record what a command showed: the person pastes the output, sees what will be sent after redaction,
// and the AI judges the check. Only the verdict, its reason and a fingerprint of the output are kept.
function RecordVerdict({ endpointKey, run, project }) {
  const [info, setInfo] = useState(null);
  const [ruleId, setRuleId] = useState('');
  const [label, setLabel] = useState('');
  const [output, setOutput] = useState('');
  const [preview, setPreview] = useState(null);
  const [verdict, setVerdict] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = () => edition.pro.proApi.verdicts(endpointKey, run, project)
    .then((d) => (d.error ? setError(d.error) : setInfo(d)))
    .catch((e) => setError(e.message));
  useEffect(() => {
    setInfo(null); setPreview(null); setVerdict(null); setError(null); setOutput('');
    load();
  }, [endpointKey, run, project]);

  const body = () => ({ run, project, rule_id: ruleId, output, command_label: label });
  const changeOutput = (value) => { setOutput(value); setPreview(null); };
  const previewIt = () => {
    setBusy(true); setError(null);
    edition.pro.proApi.previewVerdict(endpointKey, body())
      .then((d) => (d.error ? setError(d.error) : setPreview(d)))
      .catch((e) => setError(e.message))
      .finally(() => setBusy(false));
  };
  const sendIt = () => {
    setBusy(true); setError(null);
    edition.pro.proApi.judgeVerdict(endpointKey, body())
      .then((d) => {
        if (d.error) { setError(d.error); return; }
        setVerdict(d); setPreview(null); setOutput(''); load();
      })
      .catch((e) => setError(e.message))
      .finally(() => setBusy(false));
  };

  const checks = (info && info.checks) || [];
  const commands = (info && info.commands) || [];
  const verdicts = (info && info.verdicts) || [];
  const previewMatches = preview && preview.check && preview.check.id === ruleId;
  const shown = verdict ? VERDICT_LABEL[verdict.verdict] : null;

  return html`<div style="margin-top:var(--space-5);border-top:1px solid var(--line, #ddd);padding-top:var(--space-4)">
    <h4 style="margin:0 0 4px">Record what the commands showed</h4>
    <p class="subtle" style="margin-top:0">
      Run one of the commands above, paste its output here, and the AI judges the check. The output is
      cut and redacted first, and you see exactly what will be sent before it goes. The output itself is
      not stored: only a fingerprint, its length, the verdict and the one line the AI relied on.
    </p>
    <div style="display:grid;gap:var(--space-2)">
      <label>Check
        <select class="input" value=${ruleId} onChange=${(e) => { setRuleId(e.target.value); setPreview(null); }}>
          <option value="">Choose a check</option>
          ${checks.map((c) => html`<option value=${c.id}>${c.title} (${c.points} points)</option>`)}
        </select>
      </label>
      <label>Command you ran (optional)
        <select class="input" value=${label} onChange=${(e) => setLabel(e.target.value)}>
          <option value="">Not specified</option>
          ${commands.map((c) => html`<option value=${c.label}>${c.label}</option>`)}
        </select>
      </label>
      <label>Output
        <textarea class="input" rows="6" placeholder="Paste the command's output here"
          value=${output} onInput=${(e) => changeOutput(e.target.value)}
          style="font-family:var(--mono, monospace);font-size:12px"></textarea>
      </label>
    </div>
    <div style="display:flex;gap:var(--space-2);margin-top:var(--space-3);flex-wrap:wrap">
      <button class="btn" disabled=${busy || !ruleId || !output.trim()} onClick=${previewIt}>
        Preview what is sent</button>
      <button class="btn btn-primary" disabled=${busy || !previewMatches} onClick=${sendIt}>
        Send to AI and record</button>
    </div>
    ${error ? html`<div class="banner error" style="margin-top:var(--space-3)">${error}</div>` : null}
    ${preview && html`<div style="margin-top:var(--space-3)">
      <div class="subtle">What will be sent. Replaced: ${preview.counts.host} host name(s),
        ${preview.counts.address} address(es), ${preview.counts.email} e-mail address(es).
        ${preview.counts.cut ? ' The output was cut to its first 4000 characters.' : ''}
        Names that are not this host are not replaced, so check the text before you send it.</div>
      <pre style="white-space:pre-wrap;word-break:break-all;max-height:240px;overflow:auto">${preview.redacted}</pre>
    </div>`}
    ${verdict && shown && html`<div class="card" style="margin-top:var(--space-3)">
      <span class="chip" data-state=${shown.state}>${shown.text}</span>
      <p style="margin:var(--space-2) 0">${verdict.reason}</p>
      ${verdict.evidence ? html`<div class="subtle">The line it relied on:</div>
        <pre style="white-space:pre-wrap">${verdict.evidence}</pre>` : null}
      <div class="subtle">Recorded as #${verdict.id} by ${verdict.provider} (${verdict.model}).</div>
    </div>`}
    ${verdicts.length ? html`<div style="margin-top:var(--space-4)">
      <div class="subtle" style="margin-bottom:4px">Recorded for this endpoint</div>
      <table class="plain"><tbody>
        ${verdicts.map((v) => {
          const meta = VERDICT_LABEL[v.verdict] || VERDICT_LABEL.inconclusive;
          return html`<tr>
            <td class="subtle" style="white-space:nowrap">${String(v.judged_at || '').slice(0, 16).replace('T', ' ')}</td>
            <td><span class="chip" data-state=${meta.state}>${meta.text}</span></td>
            <td>${v.rule_id}</td>
            <td>${v.reason}</td>
            <td class="subtle">${v.judged_by}</td>
          </tr>`;
        })}
      </tbody></table>
    </div>` : null}
  </div>`;
}

function Overview({ ep, hostState }) {
  const rc = responseClassMeta(ep.response_class);
  const oh = originHealthMeta(ep.origin_health);

  return html`<div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:var(--space-4)">
      ${ep.risk_band && !ep.risk_excluded
        && html`<${SeverityChip} severity=${ep.risk_band} />`}
      ${ep.worst_severity && ep.worst_severity !== ep.risk_band
        && html`<span class="chip" title="Worst single issue on this endpoint">
            worst: ${ep.worst_severity}</span>`}
      <span class="chip" data-state=${rc.state}>${rc.glyph} ${rc.label}</span>
      ${ep.origin_health && ep.origin_health !== 'ok'
        && html`<span class="chip" data-state=${oh.state}>${oh.glyph} ${oh.label}</span>`}
      ${ep.origin_exposed
        && html`<span class="chip" data-state="bad">▲ Reached directly</span>`}
      ${ep.no_waf && html`<span class="chip" data-state="bad">▲ No WAF</span>`}
      ${ep.waf_protected && html`<span class="chip" data-state="good">🛡 WAF</span>`}
      ${ep.federated_auth
        && html`<span class="chip" data-state="good">✓ Federated auth</span>`}
      ${ep.mgmt_surface
        && html`<span class="chip" data-state="bad">▲ Management console</span>`}
      ${ep.remote_access_exposed
        && html`<span class="chip" data-state="bad">▲ Remote access</span>`}
      ${ep.azure_app_proxy
        && html`<span class="chip" data-state="info">● Published via App Proxy</span>`}
      ${ep.scan_artifact
        && html`<span class="chip" data-state="neutral">∅ Scan artefact</span>`}
      ${ep.cf_alias_port
        && html`<span class="chip" data-state="neutral">∅ Cloudflare alias port</span>`}
    </div>

    ${ep.scan_artifact ? html`<div class="banner info">
      httpx probed this TLS-only port over cleartext. The 400 response is the
      server behaving correctly, so this row is excluded from every count.
    </div>` : null}

    ${ep.cf_alias_port ? html`<div class="banner info">
      This is one of Cloudflare's proxy alias ports. It serves the same origin
      site as :443 rather than being an additional service, so counting it as
      extra attack surface would inflate the total several-fold.
    </div>` : null}

    ${ep.origin_exposure_reason ? html`<div class="banner">
      ${ep.origin_exposure_reason}
    </div>` : null}

    <dl class="kv">
      <${Row} label="Host">${ep.host_display || ep.host}
        ${hostState && hostState.exact ? html` <span class="chip" data-state="warn" style="margin-left:6px">disabled</span>
          <button class="btn btn-sm" style="margin-left:6px" onClick=${hostState.onToggle}>Enable this domain</button>` : null}
        ${hostState && !hostState.exact && hostState.covering ? html` <span class="chip" data-state="warn" style="margin-left:6px">disabled with ${hostState.covering}</span>` : null}
        ${hostState && !hostState.covering ? html` <button class="btn btn-sm" style="margin-left:6px"
          onClick=${hostState.onToggle}>Disable this domain</button>` : null}</Row>
      <${Row} label="Normalised host">
        <code>${ep.host}</code></Row>
      <${Row} label="Port">${ep.port} <span class="muted">
        (${titleCase(ep.port_category || '')})</span></Row>
      <${Row} label="Scheme">${ep.scheme}</Row>
      <${Row} label="Environment">${ep.env}${ep.env_source
        ? html` <span class="muted">— matched on “${ep.env_source}”</span>` : ''}</Row>
      <${Row} label="Zone">${ep.zone}</Row>
      <${Row} label="Status">${ep.status_code}</Row>
      <${Row} label="Title">${ep.title}</Row>
      <${Row} label="Title class">${titleCase(ep.title_class || '')}</Row>
      <${Row} label="Content type">${ep.content_type}</Row>
      <${Row} label="Size">${ep.content_length ? bytes(ep.content_length) : ''}</Row>
      <${Row} label="Words / lines">
        ${ep.words != null ? `${ep.words} / ${ep.lines}` : ''}</Row>
      <${Row} label="Response time">
        ${ep.response_ms != null ? ms(ep.response_ms) : ''}</Row>
      <${Row} label="Risk score">${ep.risk_excluded
        ? html`<span class="subtle">not scored — scan artefact</span>`
        : html`${ep.risk_score}/100 · ${ep.finding_count} finding${
            ep.finding_count === 1 ? '' : 's'}${ep.risk_mitigated
              ? html` <span class="muted">(reduced by a control)</span>` : ''}`}</Row>
      <${Row} label="Top finding">${ep.top_finding}</Row>
      <${Row} label="Defence layers">
        ${ep.defence_layers} of 3 <span class="muted">(WAF / auth / TLS)</span></Row>
      <${Row} label="Auth surface">${titleCase(ep.auth_surface_type || 'none')}</Row>
      <${Row} label="Final URL">${ep.final_url
        ? html`<a href=${ep.final_url} target="_blank"
                  rel="noreferrer noopener">${ep.final_url}</a>` : ''}</Row>
      <${Row} label="Redirect hops">${ep.redirect_chain_len || ''}</Row>
      <${Row} label="Identical peers">${ep.content_cluster_size > 1
        ? html`${ep.content_cluster_size} endpoints return an identical
               status, size, and title` : ''}</Row>
      <${Row} label="Probed at">${when(ep.scanned_at)}</Row>
      <${Row} label="Probes collapsed">${ep.probe_count > 1
        ? html`${ep.probe_count}${ep.intra_run_inconsistent
            ? ' — and they disagreed, see Raw' : ''}` : ''}</Row>
    </dl>
  </div>`;
}

function Dns({ ep, lists }) {
  return html`<dl class="kv">
    <${Row} label="Resolved IP"><code>${ep.host_ip}</code></Row>
    <${Row} label="A records"><${Chips} items=${lists.a} /></Row>
    <${Row} label="AAAA records"><${Chips} items=${lists.aaaa} /></Row>
    <${Row} label="CNAME chain">
      ${(lists.cname || []).length
        ? html`<div>${lists.cname.map((c, i) => html`
            <div><span class="subtle">${i === 0 ? '' : '↳ '}</span><code>${c}</code></div>`)}</div>`
        : html`<span class="subtle">—</span>`}
    </Row>
    <${Row} label="Provider chain"><${Chips} items=${lists.chain_providers} /></Row>
    <${Row} label="Origin provider">${ep.hosting_provider}
      ${ep.hosting_kind ? html` <span class="muted">(${ep.hosting_kind})</span>` : ''}</Row>
    <${Row} label="Edge provider">${ep.edge_provider}
      ${ep.edge_kind ? html` <span class="muted">(${ep.edge_kind})</span>` : ''}</Row>
    <${Row} label="CDN / WAF">${ep.cdn_name}
      ${ep.cdn_type ? html` <span class="muted">(${ep.cdn_type})</span>` : ''}</Row>
    <${Row} label="Cloudflare error">${ep.cf_error_code || ''}</Row>
    <${Row} label="Hosts on this IP">${ep.ip_cluster_size > 1
      ? html`${ep.ip_cluster_size} — anything reaching this address affects them all`
      : ''}</Row>
    <${Row} label="Resolvers used"><${Chips} items=${lists.resolvers} /></Row>
  </dl>`;
}

// Every product found on this endpoint, from every source, one row each.
function Software({ items }) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) {
    return html`<p class="subtle">No products were identified on this endpoint.</p>`;
  }
  return html`<table class="plain">
    <thead><tr><th>Kind</th><th>Product</th><th>Version</th><th>Seen via</th></tr></thead>
    <tbody>
      ${list.map((c) => html`<tr>
        <td>${c.kind}</td>
        <td>${c.name}</td>
        <td>${c.version ? html`<code>${c.version}</code>` : html`<span class="subtle">—</span>`}</td>
        <td><${Chips} items=${c.sources} /></td>
      </tr>`)}
    </tbody>
  </table>`;
}

// Favicon and JARM: fingerprints that group endpoints running the same thing.
function Fingerprints({ fp }) {
  const favicon = fp.favicon || {};
  const jarm = fp.jarm || {};
  if (!favicon.hash && !jarm.hash) return null;
  return html`<dl class="kv">
    ${favicon.hash && html`<${Row} label="Favicon hash">
      <code>${favicon.hash}</code>${favicon.shared_with
        ? html` · shared with ${favicon.shared_with} other endpoint(s) in this run`
        : ''}</Row>`}
    ${favicon.md5 && html`<${Row} label="Favicon MD5"><code>${favicon.md5}</code></Row>`}
    ${favicon.url && html`<${Row} label="Favicon URL">${favicon.url}</Row>`}
    ${jarm.hash && html`<${Row} label="JARM (TLS)">
      <code>${jarm.hash}</code>${jarm.shared_with
        ? html` · shared with ${jarm.shared_with} other endpoint(s) in this run`
        : ''}</Row>`}
  </dl>`;
}

// The start page, as a headless browser saw it. Only present when the scan
// was started with the screenshot option.
function Screenshot({ present, endpointKey, run, project, source, heading }) {
  const [src, setSrc] = useState(null);
  const fromRecheck = source === 'recheck';
  useEffect(() => {
    if (!present) return undefined;
    let url = null;
    let live = true;
    const load = fromRecheck
      ? store.recheckScreenshotUrl(endpointKey, project)
      : store.screenshotUrl(endpointKey, run, project);
    load.then((u) => {
      url = u;
      if (live) setSrc(u); else if (u) URL.revokeObjectURL(u);
    });
    return () => { live = false; setSrc(null); if (url) URL.revokeObjectURL(url); };
  }, [present, endpointKey, run, project, fromRecheck]);
  if (!present) return null;
  return html`<div style="margin-top:var(--space-4)">
    <h3 style="font-size:12px;color:var(--color-text-muted)">${heading || 'Start page'}</h3>
    ${src
      ? html`<img src=${src} alt="Screenshot of the start page" style="max-width:100%;border:1px solid var(--color-border);border-radius:6px" />`
      : html`<span class="subtle">Loading screenshot…</span>`}
  </div>`;
}

function Tech({ ep, lists, data, endpointKey, run, project, onRecheck }) {
  const checks = data?.checks || [];
  const shot = checks.find((c) => c.technique === 'screenshot' && c.status === 'ok');
  const versions = lists.tech_versions || {};
  return html`<div>
    <dl class="kv">
      <${Row} label="Web server">${ep.webserver}</Row>
      <${Row} label="Version disclosed">${ep.version_disclosure
        ? html`<span class="chip" data-state="warn">▲ ${ep.webserver_version}</span>`
        : html`<span class="subtle">no</span>`}</Row>
      <${Row} label="Technologies"><${Chips} items=${lists.tech} /></Row>
      <${Row} label="CPE products"><${Chips} items=${lists.cpe_products} /></Row>
      <${Row} label="WordPress">${ep.is_wordpress ? 'yes' : ''}</Row>
      <${Row} label="WP plugins"><${Chips} items=${lists.wp_plugins} /></Row>
    </dl>
    ${Object.keys(versions).length ? html`<div style="margin-top:var(--space-4)">
      <h3 style="font-size:12px;color:var(--color-text-muted)">Detected versions</h3>
      <table class="plain"><tbody>
        ${Object.entries(versions).map(([name, version]) => html`
          <tr><td>${name}</td><td><code>${version}</code></td></tr>`)}
      </tbody></table>
    </div>` : null}
    <div class="banner info" style="margin-top:var(--space-4)">
      Version and CPE data here comes from banner fingerprinting. It indicates
      what is probably running, not what is confirmed vulnerable.
    </div>
    <h3 style="font-size:12px;color:var(--color-text-muted);margin-top:var(--space-4)">Software bill</h3>
    <p class="subtle" style="margin:4px 0 8px">Each product once, with every source that named it.
      A source marked <code>probe</code> comes from the opt-in active checks.</p>
    <${Software} items=${data?.components || []} />
    <div style="margin-top:var(--space-4)"><${Fingerprints} fp=${data?.fingerprints || {}} /></div>
    <${Screenshot} present=${!!data?.screenshot} endpointKey=${endpointKey}
      run=${run} project=${project} />
    ${shot && html`<${Screenshot} present=${true} endpointKey=${endpointKey}
      run=${run} project=${project} source="recheck" heading="Re-checked start page" />`}
    ${edition.pro ? html`<${edition.pro.EndpointChecks} checks=${checks} project=${project}
      endpointKey=${endpointKey} run=${run} onRecheck=${() => onRecheck && onRecheck()} />` : null}
  </div>`;
}

function Related({ data }) {
  const sameHost = data.same_host || [];
  const sameIp = data.same_ip || [];
  const network = data.network;
  const cert = data.cert;
  const sameCert = data.same_cert || [];

  return html`<div>
    <h3 style="font-size:12px;color:var(--color-text-muted)">
      Other ports on this host (${sameHost.length})</h3>
    ${sameHost.length ? html`<div class="scroll-x"><table class="plain">
      <thead><tr><th>Port</th><th>Scheme</th><th>Status</th>
        <th>Class</th><th>Title</th></tr></thead>
      <tbody>${sameHost.map((r) => html`<tr>
        <td class="num">${r.port}</td><td>${r.scheme}</td>
        <td class="num">${r.status_code ?? ''}</td>
        <td>${responseClassMeta(r.response_class).label}</td>
        <td>${r.title || ''}</td></tr>`)}</tbody>
    </table></div>` : html`<p class="subtle">None.</p>`}

    <h3 style="font-size:12px;color:var(--color-text-muted);margin-top:18px">
      Other hosts on the same IP (${sameIp.length})</h3>
    ${sameIp.length ? html`<div class="chip-list">
      ${sameIp.map((r) => html`<span class="chip">${r.host}</span>`)}
    </div>` : html`<p class="subtle">None.</p>`}

    ${network ? html`<div>
      <h3 style="font-size:12px;color:var(--color-text-muted);margin-top:18px">
        Network (v2)</h3>
      <dl class="kv">
        <${Row} label="Address block">${network.cidr
          ? html`<code>${network.cidr}</code>` : ''}</Row>
        <${Row} label="Reverse DNS">${network.ptr_primary}</Row>
        <${Row} label="Foreign domains on this address">
          ${network.foreign_domain_count > 0
            ? html`<span class="chip" data-state="warn">${network.foreign_domain_count}</span>`
            : '0'}</Row>
        <${Row} label="Claimable cloud range">${network.in_claimable_range
          ? html`<span class="chip" data-state="bad">${network.claimable_provider}</span>` : ''}</Row>
      </dl>
    </div>` : null}

    ${cert ? html`<div>
      <h3 style="font-size:12px;color:var(--color-text-muted);margin-top:18px">
        Certificate (v2)</h3>
      <dl class="kv">
        <${Row} label="Subject">${cert.subject_cn}</Row>
        <${Row} label="Issuer">${cert.issuer_org || cert.issuer_cn}</Row>
        <${Row} label="Days remaining">${cert.days_remaining}</Row>
        <${Row} label="Flags"><span class="chip-list">
          ${cert.expired ? html`<span class="chip" data-state="bad">expired</span>` : null}
          ${cert.self_signed ? html`<span class="chip" data-state="bad">self-signed</span>` : null}
          ${cert.mismatched ? html`<span class="chip" data-state="bad">mismatched</span>` : null}
          ${cert.untrusted ? html`<span class="chip" data-state="warn">untrusted</span>` : null}
          ${cert.wildcard ? html`<span class="chip" data-state="info">wildcard</span>` : null}
        </span></Row>
      </dl>
      ${sameCert.length ? html`<p class="subtle" style="margin-top:6px">
        Also presented by ${sameCert.length} other endpoint(s):
        ${sameCert.slice(0, 10).map((o) => `${o.host}:${o.port}`).join(', ')}
        ${sameCert.length > 10 ? '…' : ''}
      </p>` : null}
    </div>` : null}
  </div>`;
}

function Raw({ ep }) {
  const raw = ep.raw || {};
  const extra = ep.extra || {};
  const keys = Object.keys(raw).sort();
  const inconsistent = ep.inconsistent_fields || [];

  return html`<div>
    ${inconsistent.length ? html`<div class="banner">
      Repeat probes within this scan disagreed on:
      ${inconsistent.join(', ')}. The latest observation is shown.
    </div>` : null}
    ${Object.keys(extra).length ? html`<div class="banner info">
      This file carried ${Object.keys(extra).length} column(s) eaglescope does not
      map yet: ${Object.keys(extra).join(', ')}. They are preserved here.
    </div>` : null}
    <div class="scroll-x"><table class="plain">
      <thead><tr><th>Source column</th><th>Value</th></tr></thead>
      <tbody>
        ${keys.map((key) => html`<tr>
          <td><code>${key}</code></td>
          <td style="overflow-wrap:anywhere">${raw[key] === '' || raw[key] === null
            ? html`<span class="subtle">(empty)</span>`
            : String(raw[key])}</td>
        </tr>`)}
      </tbody>
    </table></div>
  </div>`;
}

function copyCurl(ep) {
  const url = `${ep.scheme}://${ep.host_display || ep.host}:${ep.port}/`;
  navigator.clipboard.writeText(`curl -sSik --max-time 15 '${url}'`);
}
