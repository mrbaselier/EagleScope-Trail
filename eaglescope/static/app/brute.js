// Manual DNS brute force, in the scan form. Off by default, never part of a
// preset. The operator chooses a wordlist (uploaded here, or one already stored)
// and a rate. The server checks the domains, the rate and the wordlist again.
import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { store } from './store.js';

const html = htm.bind(h);

/** The signed-in user's role, or null while it loads. Viewers get no upload control. */
function useRole() {
  const [role, setRole] = useState(null);
  useEffect(() => {
    store.session().then((s) => setRole(s && s.user ? s.user.role : null)).catch(() => setRole(null));
  }, []);
  return role;
}

// A file name the server accepts: letters, digits, dot, dash, underscore, .txt.
function storedNameFor(fileName) {
  const base = String(fileName || 'wordlist').replace(/\.txt$/i, '').replace(/[^A-Za-z0-9._-]/g, '-')
    .replace(/^[^A-Za-z0-9]+/, '').slice(0, 70) || 'wordlist';
  return `${base}.txt`;
}

export function BruteForcePanel({ enabled, onEnabled, wordlist, onWordlist, rate, onRate }) {
  const role = useRole();
  const canOperate = role === 'admin' || role === 'operator';
  const [lists, setLists] = useState([]);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = () => store.wordlists()
    .then((d) => setLists(d.wordlists || []))
    .catch((e) => setError(e.message));

  useEffect(() => { if (enabled) load(); }, [enabled]);

  const upload = async (file) => {
    setError('');
    setNotice('');
    if (!file) return;
    try {
      const text = await file.text();
      const summary = await store.wordlistUpload(storedNameFor(file.name), text);
      const skipped = summary.skipped ? `, ${summary.skipped} lines skipped (not DNS names)` : '';
      setNotice(`Stored ${summary.name}: ${summary.words} names kept${skipped}.`);
      onWordlist(summary.name);
      load();
    } catch (e) {
      setError(e.message);
    }
  };

  const remove = async () => {
    if (!wordlist) return;
    setError('');
    try {
      await store.wordlistDelete(wordlist);
      setNotice(`Removed ${wordlist}.`);
      onWordlist('');
      load();
    } catch (e) {
      setError(e.message);
    }
  };

  return html`<div style="margin-top:var(--space-3)">
    <label class="facet-row" style="width:auto">
      <input type="checkbox" checked=${enabled}
        onChange=${(e) => onEnabled(e.target.checked)} />
      <span class="label">Brute-force names under my domains (MANUAL, ACTIVE, opt-in)</span>
    </label>
    <div class="subtle" style="margin-left:22px">
      ${enabled
        ? 'On. Each name in your wordlist is tried under each domain you typed, as a DNS query to that domain\'s name servers, at the rate below. Only the domains you typed are tried. Names found are probed like any other.'
        : 'Off. When on, every name in a wordlist is tried under your domains: one DNS query each. That is a lot of traffic to someone\'s DNS, so it is never part of a preset or a schedule.'}
    </div>
    ${enabled ? html`<div style="margin:var(--space-2) 0 0 22px;display:flex;flex-direction:column;gap:var(--space-2)">
      <div style="display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap">
        <span class="subtle">Wordlist</span>
        <select class="input" value=${wordlist} onChange=${(e) => onWordlist(e.target.value)}>
          <option value="">choose a stored wordlist</option>
          ${lists.map((l) => html`<option value=${l.name}>${l.name} (${l.words} names)</option>`)}
        </select>
        ${canOperate && wordlist ? html`<button class="btn btn-sm" onClick=${remove}>Remove this wordlist</button>` : null}
      </div>
      ${canOperate ? html`<div style="display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap">
        <span class="subtle">Upload a wordlist (.txt, one name per line, # for comments)</span>
        <input type="file" accept=".txt,text/plain" onChange=${(e) => upload(e.target.files[0])} />
      </div>` : html`<span class="subtle">Viewers can use stored wordlists but cannot upload one.</span>`}
      <div style="display:flex;gap:var(--space-2);align-items:center">
        <span class="subtle">Queries per second</span>
        <input class="input" type="number" min="1" max="500" style="width:90px" value=${rate}
          onInput=${(e) => onRate(e.target.value)} />
        <span class="subtle">1 to 500. Lower is politer. Wildcard zones are filtered out.</span>
      </div>
      ${notice ? html`<div class="banner success">${notice}</div>` : null}
      ${error ? html`<div class="banner error">${error}</div>` : null}
    </div>` : null}
  </div>`;
}
