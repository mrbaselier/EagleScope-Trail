// The disclaimer. It covers the application until the installation accepts it: on the first start,
// and again after a major upgrade. The server enforces the same rule, so the screen cannot be skipped.

import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { SNAP, store } from './store.js';

const html = htm.bind(h);

const BACKDROP = {
  position: 'fixed', inset: '0', background: 'rgba(15, 20, 30, 0.6)', zIndex: '10000',
  display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '24px',
};
const CARD = {
  background: 'var(--color-surface)', color: 'var(--color-text)', maxWidth: '680px', width: '100%',
  maxHeight: '90vh', overflowY: 'auto', borderRadius: '10px', padding: '28px 30px',
  boxShadow: '0 20px 60px rgba(0,0,0,0.35)', lineHeight: '1.55',
};

export function DisclaimerGate({ children }) {
  const [state, setState] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (SNAP) return;
    store.disclaimer().then(setState).catch(() => setState({ required: false }));
  }, []);

  const accept = async () => {
    setBusy(true);
    setError(null);
    try {
      setState(await store.acceptDisclaimer());
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  if (!state || !state.required) return children;

  return html`<div>
    ${children}
    <div style=${BACKDROP} role="dialog" aria-modal="true" aria-labelledby="disclaimer-title">
      <div style=${CARD}>
        <h2 id="disclaimer-title" style="margin:0 0 var(--space-3)">${state.title}</h2>
        ${state.paragraphs.map((p) => html`<p style="margin:0 0 var(--space-3)">${p}</p>`)}
        ${error && html`<div class="banner error" style="margin-bottom:var(--space-3)">${error}</div>`}
        <div style="display:flex;justify-content:flex-end">
          <button class="btn btn-primary" onClick=${accept} disabled=${busy}>I Agree & Continue</button>
        </div>
      </div>
    </div>
  </div>`;
}
