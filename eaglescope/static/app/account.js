// Manage → Account, Tokens, Users and Audit log (v3).
//
// Everyone sees their own account, password and API tokens. Admins also see
// the user list, the audit log, and can change users. The server enforces all
// of it; the admin-only parts are simply not drawn for other roles.

import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { SNAP, store } from './store.js';
import { signOut } from './auth.js';
import { when } from './lib.js';

const html = htm.bind(h);

const ROLES = ['admin', 'operator', 'viewer'];

function Banner({ result }) {
  if (!result) return null;
  return html`<div class="banner ${result.ok ? 'success' : 'error'}" style="margin-top:8px">${result.message}</div>`;
}

// Run a store call, show its outcome, and reload the list when it changes.
function useAction(reload) {
  const [result, setResult] = useState(null);
  const run = async (fn, okMessage) => {
    setResult(null);
    try {
      await fn();
      setResult({ ok: true, message: okMessage });
      if (reload) await reload();
    } catch (e) {
      setResult({ ok: false, message: e.message });
    }
  };
  return [result, run];
}

export function AccountCard({ me }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [result, setResult] = useState(null);

  const change = async (e) => {
    e.preventDefault();
    if (next !== repeat) { setResult({ ok: false, message: 'The two new passwords do not match.' }); return; }
    try {
      await store.changePassword(current, next);
      setCurrent(''); setNext(''); setRepeat('');
      setResult({ ok: true, message: 'Password changed. Other sessions were signed out.' });
    } catch (err) {
      setResult({ ok: false, message: err.message });
    }
  };

  return html`<div class="card" style="padding:var(--space-4);margin-bottom:var(--space-4)">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:var(--space-3)">
      <div>
        <strong>${me ? me.username : 'Signed in'}</strong>
        <span class="muted" style="font-size:12px"> · ${me ? me.role : ''}</span>
      </div>
      <button class="btn" type="button" onClick=${() => signOut()}>Sign out</button>
    </div>
    <form onSubmit=${change} style="margin-top:var(--space-3);display:grid;gap:6px;max-width:360px">
      <div class="muted" style="font-size:12px">Change password (at least 12 characters)</div>
      <input class="input" type="password" autocomplete="current-password" placeholder="Current password"
        value=${current} onInput=${(e) => setCurrent(e.target.value)} />
      <input class="input" type="password" autocomplete="new-password" placeholder="New password"
        value=${next} onInput=${(e) => setNext(e.target.value)} />
      <input class="input" type="password" autocomplete="new-password" placeholder="Repeat the new password"
        value=${repeat} onInput=${(e) => setRepeat(e.target.value)} />
      <button class="btn" type="submit" style="justify-self:start">Change password</button>
    </form>
    <${Banner} result=${result} />
  </div>`;
}

export function TokensCard() {
  const [tokens, setTokens] = useState(null);
  const [name, setName] = useState('');
  const [days, setDays] = useState(90);
  const [scope, setScope] = useState('full');
  const [created, setCreated] = useState(null);
  const [result, setResult] = useState(null);

  const reload = async () => setTokens(await store.tokens());
  useEffect(() => { reload().catch((e) => setResult({ ok: false, message: e.message })); }, []);
  const [, run] = useAction(reload);

  const create = async (e) => {
    e.preventDefault();
    setResult(null);
    try {
      const { token } = await store.createToken(name, Number(days), scope);
      setCreated(token);
      setName('');
      await reload();
    } catch (err) {
      setResult({ ok: false, message: err.message });
    }
  };

  return html`<div class="card" style="padding:var(--space-4);margin-bottom:var(--space-4)">
    <h3 style="margin:0 0 6px;font-size:14px">API tokens</h3>
    <p class="muted" style="margin:0 0 var(--space-3);font-size:12px">
      For scripts and integrations. Pick what the token may do. "Full" acts as you, with your role.
      The others are narrower and never reach admin routes, users, settings or tokens. It is shown
      once when created, so copy it then. Send it as <code>Authorization: Bearer &lt;token&gt;</code>.
    </p>
    ${created ? html`<div class="banner success" style="margin-bottom:var(--space-3)">
      <div>New token (copy it now; it will not be shown again):</div>
      <code style="word-break:break-all">${created}</code>
      <button class="btn" type="button" style="margin-left:8px" onClick=${() => setCreated(null)}>Done</button>
    </div>` : null}
    <form onSubmit=${create} style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      <input class="input" placeholder="Name, e.g. nightly export" value=${name} required
        onInput=${(e) => setName(e.target.value)} />
      <select class="input" value=${days} onChange=${(e) => setDays(e.target.value)}>
        <option value="30">30 days</option><option value="90">90 days</option><option value="365">365 days</option>
      </select>
      <select class="input" value=${scope} onChange=${(e) => setScope(e.target.value)}
        title="What the token may do">
        <option value="full">Full (your role)</option>
        <option value="read">Read only</option>
        <option value="scan">Scan: scans, uploads, projects, archive runs</option>
        <option value="verify">Verify: preview and start Nuclei runs</option>
      </select>
      <button class="btn" type="submit">Create token</button>
    </form>
    <${Banner} result=${result} />
    ${tokens && tokens.length ? html`<table class="data-table" style="margin-top:var(--space-3);width:100%">
      <thead><tr><th>Name</th><th>Owner</th><th>Scope</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
      <tbody>${tokens.map((t) => html`<tr key=${t.id}>
        <td>${t.name}</td><td>${t.username}</td><td><span class="chip" data-state="neutral">${t.scope || 'full'}</span></td><td>${when(t.expires_at)}</td>
        <td>${t.last_used_at ? when(t.last_used_at) : 'never'}</td>
        <td>${t.revoked
          ? html`<span class="muted">revoked</span>`
          : html`<button class="btn" type="button" onClick=${() => run(() => store.revokeToken(t.id), 'Token revoked.')}>Revoke</button>`}</td>
      </tr>`)}</tbody>
    </table>` : null}
  </div>`;
}

export function UsersCard({ me }) {
  const [users, setUsers] = useState(null);
  const [form, setForm] = useState({ username: '', display_name: '', role: 'viewer', password: '' });
  const [pwFor, setPwFor] = useState(null);
  const [pw, setPw] = useState('');
  const reload = async () => setUsers(await store.users());
  useEffect(() => { reload().catch(() => setUsers([])); }, []);
  const [result, run] = useAction(reload);

  const create = (e) => {
    e.preventDefault();
    run(async () => {
      await store.createUser(form);
      setForm({ username: '', display_name: '', role: 'viewer', password: '' });
    }, 'User created. They set up their authenticator at first sign-in.');
  };

  if (!users) return null;
  return html`<div class="card" style="padding:var(--space-4);margin-bottom:var(--space-4)">
    <h3 style="margin:0 0 6px;font-size:14px">Users</h3>
    <p class="muted" style="margin:0 0 var(--space-3);font-size:12px">
      Give each person their own account. Set an initial password and tell them it; they
      choose their own at first sign-in and set up an authenticator app.
    </p>
    <table class="data-table" style="width:100%">
      <thead><tr><th>User</th><th>Role</th><th>State</th><th></th></tr></thead>
      <tbody>${users.map((u) => html`<tr key=${u.id}>
        <td>${u.username}${u.display_name ? html` <span class="muted">${u.display_name}</span>` : ''}</td>
        <td><select class="input" value=${u.role} disabled=${u.id === me?.id}
          onChange=${(e) => run(() => store.userAction(u.id, 'role', { role: e.target.value }), 'Role changed.')}>
          ${ROLES.map((r) => html`<option value=${r}>${r}</option>`)}
        </select></td>
        <td class="muted" style="font-size:12px">
          ${[u.disabled && 'disabled', !u.mfa_confirmed && 'MFA not set up',
            u.must_change_password && 'password to change', u.locked_until && 'locked'].filter(Boolean).join(', ') || 'ok'}
        </td>
        <td style="white-space:nowrap">
          ${u.disabled
            ? html`<button class="btn" type="button" onClick=${() => run(() => store.userAction(u.id, 'enable'), 'Enabled.')}>Enable</button>`
            : html`<button class="btn" type="button" disabled=${u.id === me?.id}
                onClick=${() => run(() => store.userAction(u.id, 'disable'), 'Disabled. Their sessions and tokens ended.')}>Disable</button>`}
          <button class="btn" type="button" onClick=${() => run(() => store.userAction(u.id, 'reset-mfa'), 'Authenticator reset. They set it up again at next sign-in.')}>Reset MFA</button>
          <button class="btn" type="button" onClick=${() => setPwFor(pwFor === u.id ? null : u.id)}>Set password</button>
        </td>
      </tr>${pwFor === u.id ? html`<tr key=${`pw-${u.id}`}><td colspan="4">
        <form style="display:flex;gap:8px" onSubmit=${(e) => {
          e.preventDefault();
          run(() => store.userAction(u.id, 'reset-password', { password: pw }), 'Password set. They must change it at sign-in.')
            .then(() => { setPw(''); setPwFor(null); });
        }}>
          <input class="input" type="password" autocomplete="new-password" placeholder="New initial password (12+ characters)"
            value=${pw} onInput=${(e) => setPw(e.target.value)} />
          <button class="btn" type="submit">Set</button>
        </form></td></tr>` : null}`)}</tbody>
    </table>
    <h4 style="margin:var(--space-4) 0 6px;font-size:13px">New user</h4>
    <form onSubmit=${create} style="display:grid;gap:6px;max-width:420px">
      <input class="input" placeholder="Username" required value=${form.username}
        onInput=${(e) => setForm({ ...form, username: e.target.value })} />
      <input class="input" placeholder="Display name (optional)" value=${form.display_name}
        onInput=${(e) => setForm({ ...form, display_name: e.target.value })} />
      <select class="input" value=${form.role} onChange=${(e) => setForm({ ...form, role: e.target.value })}>
        ${ROLES.map((r) => html`<option value=${r}>${r}</option>`)}
      </select>
      <input class="input" type="password" autocomplete="new-password" placeholder="Initial password (12+ characters)" required
        value=${form.password} onInput=${(e) => setForm({ ...form, password: e.target.value })} />
      <button class="btn" type="submit" style="justify-self:start">Create user</button>
    </form>
    <${Banner} result=${result} />
  </div>`;
}

export function AuditCard() {
  const [events, setEvents] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    store.audit(200).then(setEvents).catch((e) => setError(e.message));
  }, []);
  if (error) return html`<div class="banner error">${error}</div>`;
  if (!events) return null;
  return html`<div class="card" style="padding:var(--space-4);margin-bottom:var(--space-4)">
    <h3 style="margin:0 0 6px;font-size:14px">Audit log</h3>
    <p class="muted" style="margin:0 0 var(--space-3);font-size:12px">
      Sign-ins, failed sign-ins, user and token changes, and agreement and run records as they are added.
    </p>
    <div style="max-height:360px;overflow:auto">
      <table class="data-table" style="width:100%;font-size:12px">
        <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Object</th><th>Outcome</th><th>Detail</th></tr></thead>
        <tbody>${events.map((ev) => html`<tr key=${ev.id}>
          <td>${when(ev.at)}</td><td>${ev.username || '—'}</td><td>${ev.action}</td>
          <td>${ev.object}</td><td>${ev.outcome}</td><td class="muted">${ev.detail}</td>
        </tr>`)}</tbody>
      </table>
    </div>
  </div>`;
}

// The section shown on the Manage page: own account and tokens for everyone,
// users and the audit log for admins only.
export function AccountSection() {
  const [me, setMe] = useState(null);
  useEffect(() => {
    store.session().then((s) => setMe(s.user ? { ...s.user, id: s.user.id } : null)).catch(() => setMe(null));
  }, []);
  if (SNAP) return null;
  if (!me) return null;
  return html`<div style="margin-top:var(--space-4)">
    <${AccountCard} me=${me} />
    <${TokensCard} />
    ${me.role === 'admin' ? html`<${UsersCard} me=${me} /><${AuditCard} />` : null}
  </div>`;
}
