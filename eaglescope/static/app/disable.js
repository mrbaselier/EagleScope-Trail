// Disabled domains, shared by the Discovered tab, the endpoint drawer, the results grid
// and the Configuration card. A disabled name covers its subdomains; an address covers
// only itself. The server enforces this; the browser uses the same rule to show it.
import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { store } from './store.js';

const html = htm.bind(h);

/** The host part of a name: lower case, no trailing dot, no port (IPv6 is left whole). */
export function hostOnly(value) {
  let host = String(value || '').trim().toLowerCase().replace(/\.$/, '');
  const m = host.match(/^(.+):(\d+)$/);
  if (m && !m[1].includes(':')) host = m[1];
  return host;
}

/** The disabled name that covers `host` (the host itself, or the domain above it), or null. */
export function coveringName(host, names) {
  const h = hostOnly(host);
  if (!h || !names || names.size === 0) return null;
  if (names.has(h)) return h;
  if (/^[0-9.]+$/.test(h) || h.includes(':')) return null; // addresses match exactly
  const parts = h.split('.');
  for (let i = 1; i < parts.length; i++) {
    const up = parts.slice(i).join('.');
    if (names.has(up)) return up;
  }
  return null;
}

/** True when `host` is disabled: the name itself, or a subdomain of a disabled domain. */
export function isDisabledHost(host, names) {
  return coveringName(host, names) !== null;
}

/** The project's disabled names as a Set, and a function to reload them after a change. */
export function useDisabledNames(project) {
  const [names, setNames] = useState(() => new Set());
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let cancelled = false;
    if (!project) { setNames(new Set()); return undefined; }
    store.disabledList(project)
      .then((r) => { if (!cancelled) setNames(new Set((r.disabled || []).map((d) => d.value))); })
      .catch(() => { if (!cancelled) setNames(new Set()); });
    return () => { cancelled = true; };
  }, [project, tick]);
  return { names, reload: () => setTick((n) => n + 1) };
}

/** Disable several names. Returns { added, invalid }. Nothing is scanned by this. */
export async function disableNames(project, values) {
  return store.disabledAdd(project, values);
}

/** Enable several names. Returns { enabled, missing }. */
export async function enableNames(project, values) {
  return store.disabledEnableMany(project, values);
}

/**
 * An inline message with an optional Undo. `notice` is { text, error, undoLabel, onUndo }.
 * onUndo may return a promise; the notice closes after it, and a failure is shown instead.
 */
export function Notice({ notice, onClose }) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(null);
  useEffect(() => { setFailed(null); }, [notice]);
  if (!notice) return null;
  const undo = async () => {
    setBusy(true); setFailed(null);
    try {
      await notice.onUndo();
      onClose();
    } catch (e) {
      setFailed(e.message);
    } finally {
      setBusy(false);
    }
  };
  const cls = notice.error ? 'banner error' : 'banner success';
  return html`<div class=${cls} role=${notice.error ? 'alert' : 'status'}
      style="margin-bottom:var(--space-2);display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap">
    <span style="flex:1;min-width:200px">${notice.text}${failed ? html` <strong>Could not undo: ${failed}</strong>` : null}</span>
    ${notice.onUndo ? html`<button class="btn btn-sm" disabled=${busy} onClick=${undo}>
      ${notice.undoLabel || 'Undo'}</button>` : null}
    <button class="btn btn-sm" aria-label="Dismiss" onClick=${onClose}>×</button>
  </div>`;
}
