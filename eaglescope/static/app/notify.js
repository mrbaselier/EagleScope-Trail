// Notifications for one project: when to send, and where. Shown on the project's
// Configuration page. Admins change it; everyone signed in can read it.
//
// The server keeps every webhook address and shows it without its path. The
// trigger settings here are checked again on the server, which gives the reason
// when a value is refused.

import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { store } from './store.js';
import { when } from './lib.js';

const html = htm.bind(h);

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const GRADES = ['high', 'medium', 'low'];
const HEADING = { fontSize: '12px', color: 'var(--color-text-muted)', margin: '0 0 var(--space-2)' };
const ROW = { display: 'grid', gridTemplateColumns: '200px 1fr', gap: 'var(--space-2)',
  alignItems: 'center', padding: '6px 0', borderTop: '1px solid var(--color-border, #e5e5e5)' };

const HELP = {
  slack: 'In Slack: add an "Incoming Webhook" app to a channel and paste its URL.',
  teams: 'In Teams: in the channel, use Workflows → "Post to a channel when a webhook request is received" and paste its URL. Microsoft has retired the old Office 365 connectors, so an old connector URL will not work.',
  discord: 'In Discord: channel settings → Integrations → Webhooks → New webhook, then copy its URL.',
  signal: 'Signal has no webhook of its own. Run a signal-cli REST bridge (for example bbernhard/signal-cli-rest-api) with your number registered, and enter its address (for example http://127.0.0.1:8080). Numbers go in international form, e.g. +31600000000.',
  webhook: 'Any URL that accepts a JSON POST. The whole alert is sent as JSON.',
};

export function NotifyCard({ project }) {
  const [data, setData] = useState(null);
  const [me, setMe] = useState(null);
  const [draft, setDraft] = useState(null);
  const [preview, setPreview] = useState(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState({ kind: 'slack', name: '', url: '', sender: '', recipients: '', redact: false });

  const admin = me && me.role === 'admin';

  const load = () => {
    if (!project) return;
    store.notifyGet(project).then((d) => { setData(d); setDraft(d); setError(''); })
      .catch((e) => setError(e.message));
  };

  useEffect(() => {
    store.session().then((s) => setMe(s.user || null)).catch(() => setMe(null));
  }, []);
  useEffect(() => { setPreview(null); setNotice(''); load(); }, [project]);

  if (!project) return null;
  if (!data || !draft) return html`<div class="card" style="padding:var(--space-4);margin-top:var(--space-4)">
    ${error ? html`<div class="banner">${error}</div>` : html`<span class="subtle">Loading notifications…</span>`}</div>`;

  const run = async (fn, done) => {
    setBusy(true); setError(''); setNotice('');
    try { const out = await fn(); if (done) done(out); }
    catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };

  const setTrigger = (name, key, value) => setDraft({
    ...draft, triggers: { ...draft.triggers, [name]: { ...draft.triggers[name], [key]: value } },
  });

  const saveSettings = () => run(
    () => store.notifySave(project, { enabled: draft.enabled, triggers: draft.triggers }),
    (out) => { setData(out); setDraft(out); setNotice('Saved.'); },
  );

  const addTarget = () => {
    const body = { kind: adding.kind, name: adding.name, url: adding.url, redact: adding.redact };
    if (adding.kind === 'signal') {
      body.extra = { sender: adding.sender.trim(),
        recipients: adding.recipients.split(',').map((r) => r.trim()).filter(Boolean) };
    }
    return run(() => store.notifyAddTarget(project, body), () => {
      setAdding({ ...adding, name: '', url: '', sender: '', recipients: '', redact: false });
      setNotice('Target added. Use Test to check that it arrives.');
      load();
    });
  };

  const watches = draft.triggers.product_watch.watches || [];
  const setWatch = (index, patch) => setTrigger('product_watch', 'watches',
    watches.map((w, i) => (i === index ? { ...w, ...patch } : w)));

  const check = (name, label, extra) => html`
    <div style=${ROW}>
      <label><input type="checkbox" disabled=${!admin} checked=${draft.triggers[name].enabled}
        onChange=${(e) => setTrigger(name, 'enabled', e.target.checked)} /> ${label}</label>
      <div style="display:flex;gap:var(--space-2);flex-wrap:wrap;align-items:center">${extra}</div>
    </div>`;

  const number = (name, key, min, max) => html`<input class="input" type="number" min=${min} max=${max}
    style="width:90px" disabled=${!admin} value=${draft.triggers[name][key]}
    onInput=${(e) => setTrigger(name, key, Number(e.target.value))} />`;

  const pick = (name, key, options) => html`<select class="input" disabled=${!admin}
    value=${draft.triggers[name][key]} onChange=${(e) => setTrigger(name, key, e.target.value)}>
    ${options.map((o) => html`<option value=${o}>${o}</option>`)}</select>`;

  return html`<section class="card" style="padding:var(--space-4);margin-top:var(--space-4)">
    <h3 style=${HEADING}>Notifications for this project</h3>
    <p class="subtle" style="margin:0 0 var(--space-3);max-width:760px">
      Send a message to the channels below when a scan of this project finds what you choose.
      The first scan never sends: everything would look new. Each item is sent once per channel.
      ${admin ? '' : 'Only an admin can change this.'}
    </p>

    ${error ? html`<div class="banner" style="margin-bottom:var(--space-2)">${error}</div>` : null}
    ${notice ? html`<div class="banner success" style="margin-bottom:var(--space-2)">${notice}</div>` : null}

    <label style="display:block;margin-bottom:var(--space-3)">
      <input type="checkbox" disabled=${!admin} checked=${draft.enabled}
        onChange=${(e) => setDraft({ ...draft, enabled: e.target.checked })} />
      <strong> Send notifications for this project</strong>
      ${!draft.enabled ? html` <span class="subtle">(off: nothing is sent)</span>` : null}
    </label>

    <h4 style=${HEADING}>When to send</h4>
    ${check('new_findings', 'New findings at or above', html`${pick('new_findings', 'min_severity', SEVERITIES)}
      <span class="subtle">list up to</span> ${number('new_findings', 'max_listed', 1, 100)}`)}
    ${check('new_hosts', 'A host appears that no earlier scan has seen', html`<span class="subtle">list up to</span> ${number('new_hosts', 'max_listed', 1, 100)}`)}
    ${check('worsened', 'Score rises by at least', html`${number('worsened', 'min_score_delta', 1, 100)}
      <span class="subtle">points, listing up to</span> ${number('worsened', 'max_listed', 1, 100)}`)}
    ${check('takeover', 'Dangling DNS candidates at or above', html`${pick('takeover', 'min_grade', GRADES)}`)}
    ${check('posture_drop', 'Posture index drops by at least', html`${number('posture_drop', 'min_points', 1, 100)} <span class="subtle">points</span>`)}
    ${check('data_quality', 'A scan looks broken (empty, truncated, or a schema change)', null)}

    <div style=${ROW}>
      <label><input type="checkbox" disabled=${!admin} checked=${draft.triggers.product_watch.enabled}
        onChange=${(e) => setTrigger('product_watch', 'enabled', e.target.checked)} /> Product watches</label>
      <div>
        ${watches.length === 0 ? html`<div class="subtle">None. Add one to be told when an endpoint newly matches a product.</div>` : null}
        ${watches.map((w, i) => html`<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">
          <input class="input" placeholder="Name" disabled=${!admin} value=${w.name} style="width:150px"
            onInput=${(e) => setWatch(i, { name: e.target.value })} />
          <select class="input" disabled=${!admin} value=${w.severity} onChange=${(e) => setWatch(i, { severity: e.target.value })}>
            ${SEVERITIES.map((s) => html`<option value=${s}>${s}</option>`)}</select>
          <input class="input" placeholder="Products, e.g. PHP<8, nginx" disabled=${!admin}
            value=${w.products.join(', ')} style="width:260px"
            onInput=${(e) => setWatch(i, { products: e.target.value.split(',').map((p) => p.trim()).filter(Boolean) })} />
          ${admin ? html`<button class="btn" onClick=${() => setTrigger('product_watch', 'watches', watches.filter((_, j) => j !== i))}>Remove</button>` : null}
        </div>`)}
        ${admin && watches.length < 10 ? html`<button class="btn"
          onClick=${() => setTrigger('product_watch', 'watches', [...watches, { name: '', severity: 'high', products: [] }])}>Add a watch</button>` : null}
      </div>
    </div>

    ${admin ? html`<div style="margin-top:var(--space-3);display:flex;gap:var(--space-2);flex-wrap:wrap">
      <button class="btn btn-primary" disabled=${busy} onClick=${saveSettings}>Save notification settings</button>
      <button class="btn" disabled=${busy} onClick=${() => run(() => store.notifyPreview(project), (out) => setPreview(out))}>Preview what would be sent now</button>
    </div>` : html`<div style="margin-top:var(--space-3)"><button class="btn" disabled=${busy}
      onClick=${() => run(() => store.notifyPreview(project), (out) => setPreview(out))}>Preview what would be sent now</button></div>`}

    ${preview ? html`<div style="margin-top:var(--space-3)">
      <div class="subtle">${preview.note || (preview.items && preview.items.length
        ? `${preview.items.length} item(s) for the latest scan${preview.enabled ? '' : ' — notifications are off, so nothing would be sent'}`
        : 'Nothing new in the latest scan.')}</div>
      <ul style="margin:6px 0 0 18px">${(preview.items || []).map((i) => html`<li>
        <strong>${i.severity}</strong> ${i.headline}${i.detail ? html` <span class="subtle">— ${i.detail}</span>` : null}</li>`)}</ul>
    </div>` : null}

    <h4 style=${{ ...HEADING, marginTop: 'var(--space-4)' }}>Channels</h4>
    ${draft.targets.length === 0 ? html`<div class="subtle">No channels yet.</div>` : html`<table class="table"><thead><tr>
      <th>Name</th><th>Kind</th><th>Address</th><th>Enabled</th><th>Hide hostnames</th><th></th></tr></thead><tbody>
      ${draft.targets.map((t) => html`<tr>
        <td>${t.name}</td>
        <td>${draft.kinds[t.kind] || t.kind}</td>
        <td><code>${t.url}</code>${t.kind === 'signal' ? html` <span class="subtle">from ${t.extra.sender} to ${t.extra.recipients.join(', ')}</span>` : null}</td>
        <td>${admin ? html`<input type="checkbox" checked=${t.enabled} onChange=${(e) =>
          run(() => store.notifyPatchTarget(project, t.id, { enabled: e.target.checked }), load)} />`
          : (t.enabled ? 'yes' : 'no')}</td>
        <td>${admin ? html`<input type="checkbox" checked=${t.redact} onChange=${(e) =>
          run(() => store.notifyPatchTarget(project, t.id, { redact: e.target.checked }), load)} />`
          : (t.redact ? 'yes' : 'no')}</td>
        <td style="white-space:nowrap">${admin ? html`
          <button class="btn" disabled=${busy} onClick=${() => run(() => store.notifyTestTarget(project, t.id),
            (out) => setNotice(out.ok ? `Test sent to ${t.name}.` : `Test to ${t.name} failed: ${out.message}`))}>Test</button>
          <button class="btn" style="margin-left:4px" disabled=${busy}
            onClick=${() => { if (window.confirm(`Remove ${t.name}?`)) run(() => store.notifyRemoveTarget(project, t.id), load); }}>Remove</button>` : null}</td>
      </tr>`)}</tbody></table>`}

    ${admin ? html`<div style="margin-top:var(--space-3);max-width:760px">
      <h4 style=${HEADING}>Add a channel</h4>
      <div style="display:flex;gap:var(--space-2);flex-wrap:wrap;align-items:center">
        <select class="input" value=${adding.kind} onChange=${(e) => setAdding({ ...adding, kind: e.target.value })}>
          ${Object.entries(draft.kinds).map(([k, label]) => html`<option value=${k}>${label}</option>`)}</select>
        <input class="input" placeholder="Name, e.g. Security team" value=${adding.name} style="width:200px"
          onInput=${(e) => setAdding({ ...adding, name: e.target.value })} />
        <input class="input" placeholder=${adding.kind === 'signal' ? 'Bridge address, e.g. http://127.0.0.1:8080' : 'Webhook address (https://…)'}
          value=${adding.url} style="width:340px" onInput=${(e) => setAdding({ ...adding, url: e.target.value })} />
        ${adding.kind === 'signal' ? html`
          <input class="input" placeholder="Sender, +31…" value=${adding.sender} style="width:150px"
            onInput=${(e) => setAdding({ ...adding, sender: e.target.value })} />
          <input class="input" placeholder="Recipients, comma separated" value=${adding.recipients} style="width:240px"
            onInput=${(e) => setAdding({ ...adding, recipients: e.target.value })} />` : null}
        <label><input type="checkbox" checked=${adding.redact} onChange=${(e) => setAdding({ ...adding, redact: e.target.checked })} /> Hide hostnames (for a channel outside the security team)</label>
        <button class="btn" disabled=${busy} onClick=${addTarget}>Add channel</button>
      </div>
      <p class="subtle" style="margin:6px 0 0">${HELP[adding.kind]}</p>
      <p class="subtle" style="margin:6px 0 0">The address is stored on this server and is never shown in full again.</p>
    </div>` : null}

    <h4 style=${{ ...HEADING, marginTop: 'var(--space-4)' }}>Recent sends</h4>
    ${data.recent && data.recent.length ? html`<table class="table"><thead><tr>
      <th>When</th><th>Channel</th><th>Item</th><th>Result</th></tr></thead><tbody>
      ${data.recent.map((r) => html`<tr>
        <td>${when(r.sent_at)}</td><td>${r.target}</td><td>${r.severity} — ${r.summary}</td>
        <td>${r.status === 'sent' ? 'sent' : html`<span class="chip" data-state="warn">${r.status}</span> ${r.error || ''}`}</td>
      </tr>`)}</tbody></table>`
      : html`<div class="subtle">Nothing sent yet for this project.</div>`}
  </section>`;
}
