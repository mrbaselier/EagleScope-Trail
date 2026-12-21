// Sign-in gate: named accounts with a password and an authenticator code.
//
// The browser holds a session cookie (HttpOnly, set by the server). The CSRF
// token that every write must echo back lives only in this module's memory:
// a page reload asks /api/auth/status for it again, so nothing sensitive is
// kept in localStorage. store.js attaches it to requests via getCsrf().

import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { ThemeToggle } from './theme.js';

const html = htm.bind(h);

let csrfToken = '';

export function getCsrf() {
  return csrfToken;
}

function setCsrf(value) {
  csrfToken = value || '';
}

async function call(path, body) {
  // Every POST made while signed in carries the session's security token. The server refuses
  // sign-out and the forced password change without it, which left the session valid.
  const headers = body === undefined ? {} : { 'Content-Type': 'application/json' };
  if (body !== undefined && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

// Sign out from anywhere in the app: end the session, then show the sign-in gate.
export async function signOut() {
  const done = await call('/api/auth/logout', {});
  if (!done.ok) console.warn('sign-out was not confirmed by the server', done.status);
  setCsrf('');
  window.dispatchEvent(new CustomEvent('eaglescope:signed-out'));
}

const BRAND = html`<a class="brand" href="/" title="EagleScope home" style="margin-bottom:var(--space-4)">
  <span class="brand-logo-wrap"><img class="brand-logo brand-logo-light" src="/static/img/eaglescope.png" alt="" /><img class="brand-logo brand-logo-dark" src="/static/img/eaglescope-black.jpg" alt="" /></span>
  <div class="brand-text">
    <span class="brand-title">EagleScope</span>
    <span class="brand-sub">Hunt Exposures at Eagle Speed</span>
  </div>
</a>`;

function frame(title, body) {
  return html`<div class="auth-gate">
    <div class="auth-gate-card card">
      <div style="display:flex;justify-content:flex-end;margin-bottom:var(--space-2)"><${ThemeToggle} /></div>
      ${BRAND}
      <h2 style="margin:0 0 var(--space-3);font-size:15px">${title}</h2>
      ${body}
    </div>
  </div>`;
}

function Field({ label, ...props }) {
  return html`<label class="muted" style="display:block;font-size:12px;margin-top:var(--space-3)">
    ${label}
    <input class="input" style="width:100%;box-sizing:border-box;margin-top:4px" ...${props} />
  </label>`;
}

function Errors({ text }) {
  return text ? html`<div class="banner error" style="margin-top:var(--space-3)">${text}</div>` : null;
}

function Submit({ busy, label }) {
  return html`<button class="btn btn-primary" type="submit" disabled=${busy}
    style="margin-top:var(--space-4);width:100%">${busy ? 'Checking…' : label}</button>`;
}

export function AuthGate({ children }) {
  // loading | setup | login | enrol | change | ok
  const [phase, setPhase] = useState('loading');
  const [who, setWho] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  // Carried from the password step to the enrolment step.
  const [creds, setCreds] = useState({ username: '', password: '', code: '' });
  const [enrol, setEnrol] = useState(null);
  const [setupForm, setSetupForm] = useState({ key: '', username: '', password: '', confirm: '' });
  const [changeForm, setChangeForm] = useState({ current: '', next: '', repeat: '' });

  const readStatus = async () => {
    const { data } = await call('/api/auth/status');
    if (data.user) {
      setCsrf(data.csrf);
      setWho(data.user);
      setPhase(data.user.must_change_password ? 'change' : 'ok');
      return;
    }
    setCsrf('');
    setWho(null);
    setPhase(data.setup_needed ? 'setup' : 'login');
  };

  useEffect(() => { readStatus(); }, []);

  // Any 401 (session ended, signed out elsewhere, account disabled) drops to sign-in.
  useEffect(() => {
    const back = () => {
      setCsrf('');
      setWho(null);
      setError('');
      setEnrol(null);
      setPhase('login');
    };
    window.addEventListener('eaglescope:unauthorised', back);
    window.addEventListener('eaglescope:signed-out', back);
    return () => {
      window.removeEventListener('eaglescope:unauthorised', back);
      window.removeEventListener('eaglescope:signed-out', back);
    };
  }, []);

  if (phase === 'loading') return html`<div class="loading">Loading…</div>`;
  if (phase === 'ok') return children;

  // ── first run: the setup key creates the first admin ────────────────────
  if (phase === 'setup') {
    const set = (next) => setSetupForm({ ...setupForm, ...next });
    const submit = async (e) => {
      e.preventDefault();
      setError('');
      if (setupForm.password !== setupForm.confirm) { setError('The two passwords do not match.'); return; }
      setBusy(true);
      const { ok, data } = await call('/api/auth/setup',
        { key: setupForm.key, username: setupForm.username, password: setupForm.password });
      setBusy(false);
      if (!ok) { setError(data.error || 'Setup failed.'); return; }
      setCreds({ username: setupForm.username.trim(), password: setupForm.password, code: '' });
      setSetupForm({ key: '', username: '', password: '', confirm: '' });
      setNotice('Admin account created. Sign in to set up your authenticator app.');
      setPhase('login');
    };
    return frame('Set up EagleScope', html`
      <p class="muted" style="margin:0;font-size:12px">
        This creates the first admin account. The setup key was printed once in the
        container logs (<code>docker logs</code>) when EagleScope first started, or it is
        the value of <code>EAGLESCOPE_AUTH_KEY</code>. It works only for this step.
      </p>
      <form onSubmit=${submit}>
        <${Field} label="Setup key" type="password" autofocus=${true} value=${setupForm.key}
          onInput=${(e) => set({ key: e.target.value })} />
        <${Field} label="Admin username" autocomplete="username" value=${setupForm.username}
          onInput=${(e) => set({ username: e.target.value })} />
        <${Field} label="Password (at least 12 characters)" type="password"
          autocomplete="new-password" value=${setupForm.password}
          onInput=${(e) => set({ password: e.target.value })} />
        <${Field} label="Repeat the password" type="password" autocomplete="new-password"
          value=${setupForm.confirm} onInput=${(e) => set({ confirm: e.target.value })} />
        <${Errors} text=${error} />
        <${Submit} busy=${busy} label="Create admin account" />
      </form>`);
  }

  // ── forced password change (after an admin reset, or a new account) ─────
  if (phase === 'change') {
    const set = (next) => setChangeForm({ ...changeForm, ...next });
    const submit = async (e) => {
      e.preventDefault();
      setError('');
      if (changeForm.next !== changeForm.repeat) { setError('The two new passwords do not match.'); return; }
      setBusy(true);
      const { ok, data } = await call('/api/auth/password',
        { current: changeForm.current, new: changeForm.next });
      setBusy(false);
      if (!ok) { setError(data.error || 'The password was not changed.'); return; }
      setChangeForm({ current: '', next: '', repeat: '' });
      await readStatus();
    };
    return frame('Choose a new password', html`
      <p class="muted" style="margin:0;font-size:12px">
        ${who ? `Signed in as ${who.username}. ` : ''}An admin set your password. Choose your own to continue.
      </p>
      <form onSubmit=${submit}>
        <${Field} label="Current password" type="password" autofocus=${true} value=${changeForm.current}
          onInput=${(e) => set({ current: e.target.value })} />
        <${Field} label="New password (at least 12 characters)" type="password"
          autocomplete="new-password" value=${changeForm.next}
          onInput=${(e) => set({ next: e.target.value })} />
        <${Field} label="Repeat the new password" type="password" autocomplete="new-password"
          value=${changeForm.repeat} onInput=${(e) => set({ repeat: e.target.value })} />
        <${Errors} text=${error} />
        <${Submit} busy=${busy} label="Change password" />
      </form>`);
  }

  // ── authenticator enrolment (first sign-in after an account is made) ────
  if (phase === 'enrol' && enrol) {
    const submit = async (e) => {
      e.preventDefault();
      setError('');
      setBusy(true);
      const { ok, data } = await call('/api/auth/login',
        { username: creds.username, password: creds.password, code: creds.code.trim() });
      setBusy(false);
      if (ok && data.status === 'ok') {
        setCreds({ username: '', password: '', code: '' });
        setEnrol(null);
        setCsrf(data.csrf);
        await readStatus();
        return;
      }
      setError(data.error || 'Sign-in failed.');
    };
    return frame('Set up your authenticator', html`
      <ol class="muted" style="margin:0;padding-left:18px;font-size:12px;line-height:1.6">
        <li>In an authenticator app (Aegis, Google Authenticator, 1Password and similar), scan
          the QR code. If you cannot, add the setup key by hand, or use the link on a phone.</li>
        <li>Save the recovery codes below somewhere safe. Each works once if you lose your phone.
          They are shown only now.</li>
        <li>Enter the 6-digit code the app shows.</li>
      </ol>
      ${enrol.qr ? html`<div style="margin-top:var(--space-3);display:flex;justify-content:center">
        <img src=${enrol.qr} alt="QR code: scan it with your authenticator app" width="200" height="200"
          style="background:#fff;padding:6px;border-radius:6px" />
      </div>` : null}
      <div style="margin-top:var(--space-3)">
        <div class="muted" style="font-size:12px">Or type this setup key in the app</div>
        <code style="display:block;word-break:break-all;padding:var(--space-2);border-radius:6px">${enrol.secret}</code>
        <a class="muted" style="font-size:12px" href=${enrol.uri}>Open in an authenticator app</a>
      </div>
      <div style="margin-top:var(--space-3)">
        <div class="muted" style="font-size:12px">Recovery codes</div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:4px;font-family:var(--font-mono,monospace);font-size:13px">
          ${enrol.recovery_codes.map((c) => html`<span>${c}</span>`)}
        </div>
      </div>
      <form onSubmit=${submit}>
        <${Field} label="6-digit code from the app" inputmode="numeric" autocomplete="one-time-code"
          value=${creds.code} onInput=${(e) => setCreds({ ...creds, code: e.target.value })} />
        <${Errors} text=${error} />
        <${Submit} busy=${busy} label="Finish setup and sign in" />
      </form>`);
  }

  // ── sign in ─────────────────────────────────────────────────────────────
  const submit = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setBusy(true);
    const { ok, data } = await call('/api/auth/login', {
      username: creds.username.trim(),
      password: creds.password,
      code: creds.code.trim(),
    });
    setBusy(false);
    if (ok && data.status === 'enrol') {
      setEnrol(data);
      setCreds({ ...creds, code: '' });
      setPhase('enrol');
      return;
    }
    if (ok && data.status === 'ok') {
      setCsrf(data.csrf);
      setCreds({ username: '', password: '', code: '' });
      await readStatus();
      return;
    }
    setError(data.error || 'Sign-in failed.');
  };

  return frame('Sign in', html`
    ${notice ? html`<div class="banner success" style="margin-bottom:var(--space-2)">${notice}</div>` : null}
    <form onSubmit=${submit}>
      <${Field} label="Username" autofocus=${true} autocomplete="username" value=${creds.username}
        onInput=${(e) => setCreds({ ...creds, username: e.target.value })} />
      <${Field} label="Password" type="password" autocomplete="current-password" value=${creds.password}
        onInput=${(e) => setCreds({ ...creds, password: e.target.value })} />
      <${Field} label="Authenticator code (or a recovery code). If this is your first login, don't set anything. You don't have MFA setup yet. We will setup MFA in the next step." inputmode="numeric"
        autocomplete="one-time-code" value=${creds.code}
        onInput=${(e) => setCreds({ ...creds, code: e.target.value })} />
      <${Errors} text=${error} />
      <${Submit} busy=${busy} label="Sign in" />
    </form>`);
}
