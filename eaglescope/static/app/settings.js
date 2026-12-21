// Settings: the installation-wide things. Accounts, API tokens, users and the
// audit log belong to the whole tool, not to one project, so they live here, not
// under a project's Configuration. Reached from the top bar.

import { h } from 'preact';
import htm from 'htm';
import { edition } from './edition.js';
import { AiIcon } from './icons.js';
import { AccountSection } from './account.js';
import { SNAP, authFetch, store } from './store.js';
import { useEffect, useState } from 'preact/hooks';

const html = htm.bind(h);

const HEADING = { fontSize: '12px', color: 'var(--color-text-muted)', margin: '0 0 var(--space-2)' };

/** The Settings link for the top bar. Hidden in the read-only snapshot, which has no accounts. */
export function SettingsLink({ active, show }) {
  if (SNAP || !show) return null;
  return html`<a class="btn" href="#settings" aria-current=${active ? 'page' : null}
    title="Accounts, API tokens and the audit log">Settings</a>`;
}


/** Data: export the whole installation, or import an export made by this or an earlier version. */
export function DataCard() {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [exportPw, setExportPw] = useState('');
  const [importPw, setImportPw] = useState('');
  const [confirmWord, setConfirmWord] = useState('');
  const [file, setFile] = useState(null);

  const exportNow = async () => {
    setBusy(true); setError(''); setNotice('');
    try {
      const res = await authFetch('/api/backup/export', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: exportPw }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `The export failed (${res.status}).`);
      }
      const blob = await res.blob();
      const name = (/filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '') || [])[1]
        || 'eaglescope-export.zip';
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setExportPw('');
      setNotice('Export downloaded. Keep it somewhere safe: it holds passwords, MFA secrets and API tokens.');
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };

  const importNow = async () => {
    setBusy(true); setError(''); setNotice('');
    try {
      const form = new FormData();
      form.append('file', file);
      form.append('password', importPw);
      form.append('confirm', confirmWord);
      const res = await authFetch('/api/backup/import', { method: 'POST', body: form });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error || `The import failed (${res.status}).`);
      setNotice(`${body.message} (${body.files} files restored from ${body.created_at || 'the export'}.)`);
      setImportPw(''); setConfirmWord(''); setFile(null);
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };

  return html`<section class="card" style="padding:var(--space-4);margin-top:var(--space-4);max-width:900px">
    <h3 style=${HEADING}>Data: export and import</h3>
    <p class="subtle" style="margin:0 0 var(--space-3);max-width:760px">
      A full backup of this installation: users, settings, projects, scans, reports, raw captures,
      evidence and wordlists. Use it before an upgrade, or to move to a new installation.
      The file holds password hashes, MFA secrets and API tokens. Treat it like a password.
    </p>
    ${notice ? html`<div class="banner info" style="margin-bottom:var(--space-3)">${notice}</div>` : null}
    ${error ? html`<div class="banner error" style="margin-bottom:var(--space-3)">${error}</div>` : null}

    <h4 style="margin:var(--space-3) 0 var(--space-2)">Export</h4>
    <div style="display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap">
      <input class="input" type="password" autocomplete="current-password" placeholder="Your password"
        aria-label="Your password for the export" value=${exportPw} onInput=${(e) => setExportPw(e.target.value)} />
      <button class="btn btn-primary" type="button" disabled=${busy || !exportPw} onClick=${() => exportNow()}>
        Download export</button>
    </div>

    <h4 style="margin:var(--space-4) 0 var(--space-2)">Import</h4>
    <div class="banner warn" style="margin-bottom:var(--space-3)">
      Importing replaces all current data with the contents of the export. The current data is saved
      first to <code>exports/pre-import-*.zip</code>. Nothing may be running: stop any scan and wait for
      scheduled scans to finish. You will be signed out afterwards.
    </div>
    <div style="display:grid;gap:var(--space-2);max-width:560px">
      <input class="input" type="file" accept=".zip,application/zip" aria-label="Export file"
        onChange=${(e) => setFile(e.target.files[0] || null)} />
      <input class="input" type="password" autocomplete="current-password" placeholder="Your password"
        aria-label="Your password for the import" value=${importPw} onInput=${(e) => setImportPw(e.target.value)} />
      <input class="input" placeholder="Type IMPORT to confirm" aria-label="Type IMPORT to confirm"
        value=${confirmWord} onInput=${(e) => setConfirmWord(e.target.value)} />
      <div><button class="btn btn-danger" type="button"
        disabled=${busy || !file || !importPw || confirmWord !== 'IMPORT'} onClick=${() => importNow()}>
        Replace all data with this export</button></div>
    </div>
  </section>`;
}

export function SettingsView({ inPageHeader = false }) {
  const [me, setMe] = useState(null);
  const [checked, setChecked] = useState(false);
  useEffect(() => {
    store.session().then((s) => setMe(s.user || null)).catch(() => setMe(null)).finally(() => setChecked(true));
  }, []);
  if (SNAP) return null;
  if (!checked) return null;
  // Settings is for admins only. Everyone else keeps their own sign-in and tokens under My account.
  if (!me || me.role !== 'admin') {
    return html`<div class="view-scroll"><div class="banner info" style="max-width:760px">
      Only an admin can open Settings. Your own password and API tokens are under My account.</div></div>`;
  }
  const P = edition.pro;
  return html`<div class="view-scroll">
    ${inPageHeader ? null : html`<h2 style="margin:0 0 var(--space-1)">Settings</h2>`}
    ${P ? null : html`<section class="card" style="padding:var(--space-4);margin-bottom:var(--space-4);max-width:900px">
      <h3 style=${HEADING}>Trail version</h3>
      <p style="margin:0">Trail version: use EagleScope Pro for full features.</p></section>`}
    <p class="subtle" style="margin:0 0 var(--space-3);max-width:760px">
      These apply to the whole installation, not to one project. Users, roles and the audit log are
      under Accounts and sign-in.
    </p>
    ${P ? html`<${P.LicenceCard} />` : null}
    <${DataCard} />
    ${P ? html`<${P.SiteCard} />` : null}
    ${P ? html`<${P.ContractTextCard} />` : null}
    ${P ? html`<${P.AgreementSwitchCard} />` : null}
    ${P ? html`<${P.AiCard} />` : null}

    <section class="card" style="padding:var(--space-4);margin-top:var(--space-4);max-width:900px">
      <h3 style=${HEADING}>If you cannot sign in as an admin</h3>
      <p class="subtle" style="margin:0 0 var(--space-2)">
        Run these on the server, not in the browser. They work without signing in, and every
        change is recorded in the audit log as made from the command line. The full steps are in
        the manual, under "Recovering admin access".
      </p>
      <pre style="font-size:12px;white-space:pre-wrap;margin:0">docker compose exec eaglescope eaglescope user list
docker compose exec eaglescope eaglescope user reset-password NAME
docker compose exec eaglescope eaglescope user reset-mfa NAME
docker compose exec eaglescope eaglescope user unlock NAME
docker compose exec eaglescope eaglescope user enable NAME
docker compose exec eaglescope eaglescope user create-admin NAME</pre>
    </section>
  </div>`;
}




