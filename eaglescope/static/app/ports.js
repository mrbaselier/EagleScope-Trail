// Port picker, shared by the scan form and the schedule form.
//
// The named profiles (Standard web, Common, Wide) come from the server's
// catalogue, so both forms always offer the same choices. "Custom port list"
// shows a text box. The server does the real validation when the scan or
// schedule is saved; `previewPorts` only gives the person typing live feedback.

import { h } from 'preact';
import htm from 'htm';

const html = htm.bind(h);

export const CUSTOM = 'custom';
// Mirrors MAX_CUSTOM_PORTS in eaglescope/scan/options.py. Only used for the
// live hint; the server's limit is the one that applies.
export const MAX_CUSTOM_PORTS = 500;

/** Client-side preview of a typed port list: { count, error }. */
export function previewPorts(text) {
  const tokens = String(text || '').trim().split(/[\s,;]+/).filter(Boolean);
  const ports = new Set();
  for (const token of tokens) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(token);
    if (!match) return { count: 0, error: `"${token}" is not a port or a range.` };
    const low = Number(match[1]);
    const high = Number(match[2] ?? match[1]);
    if (low < 1 || high > 65535 || low > high) {
      return { count: 0, error: `"${token}" is outside 1-65535, or the range runs backwards.` };
    }
    for (let port = low; port <= high; port += 1) {
      ports.add(port);
      if (ports.size > MAX_CUSTOM_PORTS) {
        return { count: ports.size, error: `A custom list may hold at most ${MAX_CUSTOM_PORTS} ports.` };
      }
    }
  }
  if (!ports.size) return { count: 0, error: 'Enter at least one port, such as 80, 443 or 8000-8100.' };
  return { count: ports.size, error: '' };
}

/** The error to show for the current selection, or '' when it is usable. */
export function portSelectionError(profile, customPorts) {
  return profile === CUSTOM ? previewPorts(customPorts).error : '';
}

export function PortPicker({ options, profile, setProfile, customPorts, setCustomPorts }) {
  const spec = (options.profiles || {})[profile] || {};
  const preview = profile === CUSTOM ? previewPorts(customPorts) : null;
  return html`<div>
    <label class="subtle" style="display:block;margin-bottom:var(--space-1)">How many ports to check</label>
    <select class="input" value=${profile} onChange=${(e) => setProfile(e.target.value)}>
      ${Object.entries(options.profiles || {}).map(([key, entry]) => html`
        <option value=${key}>
          ${entry.custom ? entry.label : `${entry.label} (${entry.port_count} ports)`}
        </option>`)}
    </select>
    ${profile === CUSTOM ? html`
      <textarea class="input" rows="2" spellcheck="false"
        style="width:100%;margin-top:6px;font-family:var(--font-mono)"
        placeholder="80, 443, 8000-8100"
        value=${customPorts} onInput=${(e) => setCustomPorts(e.target.value)}></textarea>
      <div style=${`margin-top:var(--space-1);font-size:12px;color:${preview.error ? 'var(--color-danger)' : 'var(--color-text-subtle)'}`}>
        ${preview.error || `${preview.count} port${preview.count === 1 ? '' : 's'} · up to ${MAX_CUSTOM_PORTS}, separated by commas or spaces. Ranges such as 8000-8100 are fine.`}
      </div>` : null}
    <div class="subtle" style="margin-top:var(--space-1)">${spec.note || ''}</div>
  </div>`;
}
