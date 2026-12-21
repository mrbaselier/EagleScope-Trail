// Devices: every host of the run as a device, typed from its services and its recognised product.
// Reads /api/devices. The type chips show the count of each type for the whole run; the filters
// narrow the table below them.
import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { store, SNAP } from './store.js';

const html = htm.bind(h);

// Used until the server's labels arrive, and by the graph's details panel.
export const DEVICE_LABELS = {
  network_device: 'Network & security device',
  remote_access: 'Remote access',
  database: 'Database',
  file_transfer: 'File transfer / storage',
  iot: 'IoT / building / printer',
  management: 'Management console',
  webmail: 'Webmail',
  web: 'Web service',
  other: 'Other',
};

const KIND_ORDER = ['network_device', 'remote_access', 'management', 'database', 'file_transfer',
  'webmail', 'iot', 'web', 'other'];

const chipStyle = (on) => `border:1px solid var(--color-border);border-radius:999px;padding:3px 10px;`
  + `font-size:12px;cursor:pointer;background:${on ? 'var(--color-primary)' : 'var(--color-surface)'};`
  + `color:${on ? 'var(--color-primary-contrast, #fff)' : 'var(--color-text)'}`;

const badgeStyle = (web) => 'display:inline-block;margin:2px 4px 2px 0;padding:1px 6px;'
  + 'border-radius:6px;font-size:11px;border:1px solid var(--color-border);'
  + (web ? '' : 'font-weight:600;');

export function DevicesView({ run, project }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [kinds, setKinds] = useState([]);
  const [product, setProduct] = useState('');
  const [port, setPort] = useState('');
  const [q, setQ] = useState('');
  const [nonweb, setNonweb] = useState(false);

  useEffect(() => {
    if (SNAP) return;
    setError(null);
    store.devicesList({
      run, project, kind: kinds.join(',') || undefined, product: product || undefined,
      port: port || undefined, q: q || undefined, nonweb: nonweb ? 1 : undefined,
    }).then((d) => (d.error ? setError(d.error) : setData(d)))
      .catch((e) => setError(e.message));
  }, [run, project, kinds.join(','), product, port, q, nonweb]);

  const toggleKind = (kind) => setKinds((cur) => (cur.includes(kind)
    ? cur.filter((k) => k !== kind) : [...cur, kind]));
  const clear = () => { setKinds([]); setProduct(''); setPort(''); setQ(''); setNonweb(false); };

  if (error) return html`<p class="subtle">${error}</p>`;
  if (!data) return html`<p class="subtle">Loading devices…</p>`;

  const labels = { ...DEVICE_LABELS, ...(data.kind_labels || {}) };
  const present = KIND_ORDER.filter((k) => (data.kinds || {})[k]);
  const active = kinds.length || product || port || q || nonweb;

  return html`<div>
    ${data.port_data ? null : html`<div class="banner warn" style="margin-bottom:var(--space-3)">
      This run was scanned before open ports were kept, so only web services are shown. A new scan
      shows non-web services too, such as SSH, RDP and VPN ports.</div>`}

    <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:var(--space-3)">
      <button type="button" style=${chipStyle(!kinds.length)} onClick=${() => setKinds([])}>
        All · ${data.total}</button>
      ${present.map((k) => html`<button type="button" key=${k} style=${chipStyle(kinds.includes(k))}
        aria-pressed=${kinds.includes(k)} onClick=${() => toggleKind(k)}>
        ${labels[k] || k} · ${data.kinds[k]}</button>`)}
    </div>

    <div style="display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin-bottom:var(--space-3)">
      <input class="input" placeholder="Product, e.g. FortiGate or NetScaler" aria-label="Product"
        value=${product} onInput=${(e) => setProduct(e.target.value)} style="min-width:220px" />
      <input class="input" type="number" min="1" max="65535" placeholder="Port, e.g. 22"
        aria-label="Port" value=${port} onInput=${(e) => setPort(e.target.value)} style="width:140px" />
      <input class="input" placeholder="Search host, IP, title or service" aria-label="Search devices"
        value=${q} onInput=${(e) => setQ(e.target.value)} style="min-width:240px" />
      <label class="subtle" style="font-size:12px;display:inline-flex;gap:6px;align-items:center">
        <input type="checkbox" checked=${nonweb} onChange=${(e) => setNonweb(e.target.checked)} />
        Non-web services only</label>
      ${active ? html`<button class="btn btn-sm" type="button" onClick=${() => clear()}>Clear filters</button>` : null}
      <span class="subtle" style="font-size:12px">${data.devices.length} of ${data.total} hosts</span>
    </div>

    ${data.devices.length === 0 ? html`<p class="subtle">No device matches these filters.</p>` : html`
    <div class="scroll-x"><table class="data-table" style="width:100%">
      <thead><tr>
        <th>Host</th><th>Type</th><th>Product</th><th>Services</th><th>Web</th><th>Risk</th><th>Title</th>
      </tr></thead>
      <tbody>
        ${data.devices.map((d) => html`<tr key=${d.host}>
          <td><div style="font-family:var(--font-mono);font-size:12px;word-break:break-all">${d.host}</div>
            ${d.ip ? html`<div class="subtle" style="font-size:11px">${d.ip}</div>` : null}</td>
          <td>${labels[d.kind] || d.kind}</td>
          <td>${d.identified ? html`<strong>${d.product}</strong>` : html`<span class="subtle">Unidentified</span>`}</td>
          <td style="max-width:360px">${d.services.map((s) => html`<span key=${s.port}
            style=${badgeStyle(s.web)}>${s.port} ${s.service}</span>`)}</td>
          <td>${d.web_endpoints || '–'}</td>
          <td>${d.risk || 0}</td>
          <td style="max-width:260px;font-size:12px">${d.title || ''}</td>
        </tr>`)}
      </tbody>
    </table></div>`}
  </div>`;
}
