// Dashboard charts for the executive page: finding age, scan health, posture
// radar, finding flow (Sankey), host treemap, host bubble and port exposure.
//
// Same rules as charts.js: inline SVG, reserved status colours with a text label
// beside them, a table view behind every chart, text in text tokens, one axis per
// chart. Every number comes from /api/visuals, which reads stored tables only.

import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { authFetch } from './store.js';
import { RankedBars, SEVERITY_TOKEN, SERIES, TableView, Legend } from './charts.js';

const html = htm.bind(h);

const fmt = (n) => (n === null || n === undefined ? '–' : Number(n).toLocaleString());

const STATE_TOKEN = {
  before: 'var(--color-text-subtle)',
  kept: 'var(--status-high)',
  fixed: 'var(--status-good)',
  new: 'var(--status-critical)',
  now: 'var(--color-text-subtle)',
};

// Card wrapper with a short explanation, so each chart says what it measures.
function Panel({ title, note, children }) {
  return html`<section class="card no-print-break" style="margin-bottom:var(--space-4)">
    <h3 style="margin-top:0">${title}</h3>
    ${note && html`<p class="subtle" style="margin:0 0 var(--space-3);font-size:12px">${note}</p>`}
    ${children}
  </section>`;
}

// Table view shared by every chart: rows is an array of plain objects.
function Data({ columns, rows }) {
  const [open, setOpen] = useState(false);
  return html`<${TableView} columns=${columns} rows=${rows} open=${open}
    onToggle=${() => setOpen(!open)} />`;
}

// ── Finding age ──────────────────────────────────────────────────────────────

export function AgeChart({ age }) {
  const rows = age.buckets.map((b) => ({ label: b.label, value: b.count }));
  return html`<${Panel} title="How long open findings have been open"
      note=${`Measured from the run that first saw each finding to today. `
        + `Stale means ${age.stale_days} days or more.`}>
    <div style="display:flex;gap:var(--space-4);flex-wrap:wrap;margin-bottom:var(--space-3)">
      <div><div class="kpi-value">${fmt(age.open)}</div><div class="kpi-label">open</div></div>
      <div><div class="kpi-value">${fmt(age.stale)}</div><div class="kpi-label">stale</div></div>
      <div><div class="kpi-value">${age.median_open_days ?? '–'}</div>
        <div class="kpi-label">median days open</div></div>
      <div><div class="kpi-value">${age.median_days_to_fix ?? '–'}</div>
        <div class="kpi-label">median days to fix (${fmt(age.fixed)} fixed)</div></div>
    </div>
    <${RankedBars} rows=${rows} valueKey="value" labelKey="label" />
    <${Data} columns=${[{ key: 'label', label: 'Age' },
      { key: 'value', label: 'Open findings', align: 'right' }]}
      rows=${rows.map((r) => ({ label: r.label, value: fmt(r.value) }))} />
  </${Panel}>`;
}

// ── Scan health ──────────────────────────────────────────────────────────────

export function ScanHealth({ health }) {
  const tiles = [
    { label: 'endpoints with no answer', value: `${health.scan_unanswered_pct}%`,
      bad: health.scan_unanswered_pct > 10 },
    { label: 'hostnames with no address', value: `${health.scan_unresolved_pct}%`,
      bad: health.scan_unresolved_pct > 10 },
    { label: 'collectors skipped', value: health.collectors_total
        ? `${fmt(health.scan_collectors_skipped)} of ${fmt(health.collectors_total)}` : 'not recorded',
      bad: health.collectors_total > 0 && health.scan_collectors_skipped > 0 },
    { label: 'scan finished', value: health.scan_incomplete ? 'incomplete' : 'complete',
      bad: !!health.scan_incomplete },
  ];
  return html`<${Panel} title="Scan health"
      note="How much of this scan can be trusted. 'No answer' covers timeouts, refusals and resets; the scanner does not store them separately.">
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:var(--space-3)">
      ${tiles.map((t) => html`<div class="card" style="padding:var(--space-3)">
        <div class="kpi-value" style=${t.bad ? 'color:var(--status-high)' : ''}>
          ${t.bad ? '▲ ' : ''}${t.value}</div>
        <div class="kpi-label">${t.label}</div>
      </div>`)}
    </div>
    <${Data} columns=${[{ key: 'label', label: 'Measure' }, { key: 'value', label: 'Value', align: 'right' }]}
      rows=${tiles.map((t) => ({ label: t.label, value: t.value }))} />
  </${Panel}>`;
}

// ── Posture radar ────────────────────────────────────────────────────────────

export function RadarChart({ current, previous, size = 420 }) {
  const n = current.length;
  const cx = size / 2, cy = size / 2, radius = size * 0.27;
  const point = (i, value) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const r = radius * ((value ?? 0) / 100);
    return [cx + r * Math.cos(angle), cy + r * Math.sin(angle)];
  };
  const shape = (axes) => axes.map((a, i) => point(i, a.value).join(',')).join(' ');
  const rings = [25, 50, 75, 100];
  const labelAt = (i) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return [cx + (radius + 30) * Math.cos(angle), cy + (radius + 30) * Math.sin(angle)];
  };
  // Labels on the right of the chart grow right, on the left grow left, so none is cut off.
  const anchorAt = (i) => {
    const c = Math.cos(-Math.PI / 2 + (2 * Math.PI * i) / n);
    return c > 0.25 ? 'start' : c < -0.25 ? 'end' : 'middle';
  };
  const rows = current.map((a, i) => ({
    label: a.label,
    now: a.value === null ? '–' : `${a.value}%`,
    before: previous && previous[i] && previous[i].value !== null ? `${previous[i].value}%` : '–',
  }));
  return html`<div>
    <svg viewBox=${`0 0 ${size} ${size}`} role="img" aria-label="Posture radar, higher is better"
         style="width:100%;max-width:${size}px;display:block;margin:0 auto">
      ${rings.map((ring) => html`<polygon points=${current.map((_, i) => point(i, ring).join(',')).join(' ')}
        fill="none" stroke="var(--color-border)" stroke-width="1" />`)}
      ${current.map((_, i) => {
        const [x, y] = point(i, 100);
        return html`<line x1=${cx} y1=${cy} x2=${x} y2=${y} stroke="var(--color-border)" stroke-width="1" />`;
      })}
      ${previous && html`<polygon points=${shape(previous)} fill="none"
        stroke="var(--color-text-subtle)" stroke-width="1.5" stroke-dasharray="4 3">
        <title>Previous run</title></polygon>`}
      <polygon points=${shape(current)} fill=${SERIES[0]} fill-opacity="0.18"
        stroke=${SERIES[0]} stroke-width="2"><title>This run</title></polygon>
      ${current.map((a, i) => {
        const [x, y] = point(i, a.value);
        return html`<circle cx=${x} cy=${y} r="4" fill=${SERIES[0]}
          stroke="var(--color-surface)" stroke-width="2"><title>${a.label}: ${a.value ?? 'n/a'}%</title></circle>`;
      })}
      ${current.map((a, i) => {
        const [x, y] = labelAt(i);
        return html`<text x=${x} y=${y} text-anchor=${anchorAt(i)} dominant-baseline="middle"
          font-size="11" fill="var(--color-text)">${a.label}</text>`;
      })}
    </svg>
    <div class="chip-list" style="margin-top:6px"><span class="chip">
      <span aria-hidden="true" style=${`display:inline-block;width:9px;height:9px;border-radius:2px;background:${SERIES[0]}`}></span>
      This run</span>
      ${previous && html`<span class="chip">
        <span aria-hidden="true" style="display:inline-block;width:9px;height:9px;border:1px dashed var(--color-text-subtle)"></span>
        Previous run</span>`}</div>
    <${Data} columns=${[{ key: 'label', label: 'Axis' }, { key: 'now', label: 'This run', align: 'right' },
      { key: 'before', label: 'Previous', align: 'right' }]} rows=${rows} />
  </div>`;
}

// ── Posture ring ─────────────────────────────────────────────────────────────

// Residual risk, 0 to 100, higher is worse (the same direction as every score in
// the app). Colour steps through the reserved status palette, and the change since
// the previous run is written out, so colour is never the only signal.
export function PostureRing({ value, previous, size = 128 }) {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  const colour = v <= 25 ? 'var(--status-good)'
    : v <= 50 ? 'var(--status-medium)' : 'var(--status-critical)';
  const r = size * 0.42, c = size / 2;
  let change = null;
  if (previous !== null && previous !== undefined) {
    const delta = Math.round((v - previous) * 10) / 10;
    change = delta === 0 ? 'No change since the last scan'
      : delta > 0 ? `▲ ${delta} worse than the last scan`
      : `▼ ${-delta} better than the last scan`;
  }
  return html`<div style="display:flex;flex-direction:column;align-items:center">
    <svg viewBox=${`0 0 ${size} ${size}`} width=${size} height=${size} role="img"
         aria-label=${`Residual risk ${Math.round(v)} out of 100`} style="display:block">
      <circle cx=${c} cy=${c} r=${r} fill="none" stroke="var(--color-surface-muted)" stroke-width="10" />
      <circle cx=${c} cy=${c} r=${r} fill="none" stroke=${colour} stroke-width="10"
        stroke-linecap="round" pathLength="100" stroke-dasharray=${`${v} 100`}
        transform=${`rotate(-90 ${c} ${c})`}>
        <title>${Math.round(v)} out of 100</title></circle>
      <text x=${c} y=${c + 8} text-anchor="middle" font-size="26" font-weight="700"
        fill="var(--color-text)">${Math.round(v)}</text>
    </svg>
    ${change && html`<div class="kpi-note" style="text-align:center;max-width:160px">${change}</div>`}
  </div>`;
}

// ── Finding flow (Sankey) ────────────────────────────────────────────────────

// Three columns: open at the previous run -> still open / fixed / new -> open now.
// Node heights share one scale, so a ribbon's thickness is its finding count.
export function FlowChart({ flow, previousLabel }) {
  if (!flow.available) {
    return html`<p class="subtle">${flow.reason}</p>`;
  }
  const width = 640, height = 300, nodeW = 16, gap = 8;
  const byId = Object.fromEntries(flow.nodes.map((n) => [n.id, n]));
  const column = { before: 0, kept: 1, fixed: 1, new: 1, now: 2 };
  const order = { before: 0, kept: 0, fixed: 1, new: 2, now: 0 };
  const colX = [4, (width - nodeW) / 2, width - nodeW - 4];

  const columnTotal = [0, 1, 2].map((c) => flow.nodes
    .filter((n) => column[n.id] === c).reduce((s, n) => s + n.count, 0));
  // Room above the middle column for its labels, so they are not cut off.
  const headroom = 26;
  const scale = (height - headroom - 3 * gap) / Math.max(1, ...columnTotal);

  // Vertical position of each node within its column.
  const pos = {};
  [0, 1, 2].forEach((c) => {
    let y = gap + (c === 1 ? headroom : 0);
    flow.nodes.filter((n) => column[n.id] === c)
      .sort((a, b) => order[a.id] - order[b.id])
      .forEach((n) => {
        pos[n.id] = { y, h: Math.max(2, n.count * scale) };
        y += pos[n.id].h + gap * 2;
      });
  });

  // Ribbons stack inside each node in the order of their targets.
  const used = {};
  const ribbons = flow.links.map((link) => {
    const src = pos[link.source], dst = pos[link.target];
    const thick = link.value * scale;
    const sy = src.y + (used[`out:${link.source}`] || 0);
    const ty = dst.y + (used[`in:${link.target}`] || 0);
    used[`out:${link.source}`] = (used[`out:${link.source}`] || 0) + thick;
    used[`in:${link.target}`] = (used[`in:${link.target}`] || 0) + thick;
    const x0 = colX[column[link.source]] + nodeW, x1 = colX[column[link.target]];
    const mid = (x0 + x1) / 2;
    const d = `M${x0},${sy} C${mid},${sy} ${mid},${ty} ${x1},${ty}`
      + ` L${x1},${ty + thick} C${mid},${ty + thick} ${mid},${sy + thick} ${x0},${sy + thick} Z`;
    return { link, d };
  });

  const rows = flow.nodes.map((n) => ({
    label: n.label, count: fmt(n.count),
    severity: Object.entries(n.severity).map(([k, v]) => `${k} ${v}`).join(', ') || '–',
  }));

  return html`<div>
    <svg viewBox=${`0 0 ${width} ${height}`} role="img"
         aria-label=${`Findings flowing from ${previousLabel || 'the previous run'} to this run`}
         style="width:100%;display:block">
      ${ribbons.map(({ link, d }) => html`<path d=${d}
        fill=${STATE_TOKEN[link.target]} fill-opacity="0.28" stroke="none">
        <title>${byId[link.source].label} to ${byId[link.target].label}: ${fmt(link.value)}</title></path>`)}
      ${flow.nodes.map((n) => {
        const p = pos[n.id];
        const x = colX[column[n.id]];
        const labelLeft = column[n.id] === 2;
        const labelHere = column[n.id] === 1;
        return html`<g>
          <rect x=${x} y=${p.y} width=${nodeW} height=${p.h} rx="3"
            fill=${STATE_TOKEN[n.id]}><title>${n.label}: ${fmt(n.count)}</title></rect>
          <text x=${labelLeft ? x - 6 : x + nodeW + 6} y=${p.y + 12}
            text-anchor=${labelLeft ? 'end' : 'start'} font-size="11"
            fill="var(--color-text)" stroke="var(--color-surface)" stroke-width="3"
            paint-order="stroke">${n.label}</text>
          <text x=${labelLeft ? x - 6 : x + nodeW + 6} y=${p.y + 26}
            text-anchor=${labelLeft ? 'end' : 'start'} font-size="11"
            fill="var(--color-text-subtle)" stroke="var(--color-surface)" stroke-width="3"
            paint-order="stroke">${fmt(n.count)}</text>
        </g>`;
      })}
    </svg>
    <${Legend} items=${flow.nodes.filter((n) => n.id !== 'before' && n.id !== 'now')
      .map((n) => ({ label: n.label, colour: STATE_TOKEN[n.id], value: n.count }))} />
    <${Data} columns=${[{ key: 'label', label: 'Stage' }, { key: 'count', label: 'Findings', align: 'right' },
      { key: 'severity', label: 'By severity' }]} rows=${rows} />
  </div>`;
}

// ── Host treemap ─────────────────────────────────────────────────────────────

// Squarified layout (Bruls, Huijing, van Wijk). Items need a positive `size`.
export function squarify(nodes, x, y, w, h) {
  const total = nodes.reduce((s, n) => s + n.size, 0);
  if (!total || w <= 0 || h <= 0) return [];
  const scale = (w * h) / total;
  let rest = nodes.map((n) => ({ node: n, area: n.size * scale }))
    .sort((a, b) => b.area - a.area);
  const out = [];
  const worst = (row, side) => {
    const sum = row.reduce((s, r) => s + r.area, 0);
    const max = Math.max(...row.map((r) => r.area));
    const min = Math.min(...row.map((r) => r.area));
    return Math.max((side * side * max) / (sum * sum), (sum * sum) / (side * side * min));
  };
  while (rest.length) {
    const side = Math.min(w, h);
    let k = 1;
    while (k < rest.length && worst(rest.slice(0, k + 1), side) <= worst(rest.slice(0, k), side)) k++;
    const row = rest.slice(0, k);
    rest = rest.slice(k);
    const sum = row.reduce((s, r) => s + r.area, 0);
    if (w >= h) {
      const colW = sum / h;
      let cy = y;
      row.forEach((r) => {
        const rh = r.area / colW;
        out.push({ node: r.node, x, y: cy, w: colW, h: rh });
        cy += rh;
      });
      x += colW; w -= colW;
    } else {
      const rowH = sum / w;
      let cx = x;
      row.forEach((r) => {
        const cw = r.area / rowH;
        out.push({ node: r.node, x: cx, y, w: cw, h: rowH });
        cx += cw;
      });
      y += rowH; h -= rowH;
    }
  }
  return out;
}

// A label that fits a box. Returns the text cut with an ellipsis, or null when the box is too small
// for even a few characters: a box with no label is better than a label cut to nothing.
export function fitLabel(text, boxWidth, fontSize = 10) {
  const charW = fontSize * 0.6;
  const maxChars = Math.floor((boxWidth - 8) / charW);
  if (maxChars < 4) return null;
  const t = String(text || '');
  return t.length <= maxChars ? t : `${t.slice(0, maxChars - 1)}…`;
}

export function TreeMap({ treemap }) {
  const width = 960, height = 420, pad = 3, head = 16;
  const groups = treemap.groups.map((g) => ({
    label: g.label,
    size: g.children.reduce((s, c) => s + c.size, 0),
    children: g.children,
  }));
  const boxes = squarify(groups, 0, 0, width, height);
  const colourOf = (sev) => (sev && SEVERITY_TOKEN[sev]) || 'var(--color-surface-muted)';

  return html`<div>
    <svg viewBox=${`0 0 ${width} ${height}`} role="img"
         aria-label="Hosts by environment, sized by endpoints, coloured by worst open finding"
         style="width:100%;display:block">
      ${boxes.map((g) => {
        const inner = squarify(g.node.children, g.x + pad, g.y + pad + head,
          Math.max(0, g.w - 2 * pad), Math.max(0, g.h - 2 * pad - head));
        return html`<g>
          <rect x=${g.x} y=${g.y} width=${g.w} height=${g.h} fill="var(--color-surface)" />
          ${inner.map((c) => html`<g>
            <rect x=${c.x + 1} y=${c.y + 1} width=${Math.max(0, c.w - 2)} height=${Math.max(0, c.h - 2)}
              rx="2" fill=${colourOf(c.node.severity)} fill-opacity=${c.node.severity ? 0.85 : 0.5}>
              <title>${c.node.label}: ${fmt(c.node.size)} endpoints${c.node.severity ? `, worst open ${c.node.severity}` : ', no open finding'}</title>
            </rect>
            ${c.h > 16 && fitLabel(c.node.label, c.w, 10) && html`<text x=${c.x + 5} y=${c.y + 13} font-size="10"
              fill="var(--color-text)" style="pointer-events:none">${fitLabel(c.node.label, c.w, 10)}</text>`}
          </g>`)}
          ${fitLabel(`${g.node.label} · ${fmt(g.node.size)}`, g.w - 2 * pad, 12) && html`<text x=${g.x + pad + 2} y=${g.y + head - 3}
            font-size="12" font-weight="600" fill="var(--color-text)">${fitLabel(`${g.node.label} · ${fmt(g.node.size)}`, g.w - 2 * pad, 12)}</text>`}
        </g>`;
      })}
    </svg>
    <div class="chip-list" style="margin-top:6px">
      ${['critical', 'high', 'medium', 'low', 'info'].map((s) => html`<span class="chip">
        <span aria-hidden="true" style=${`display:inline-block;width:9px;height:9px;border-radius:2px;background:${colourOf(s)}`}></span>
        ${s}</span>`)}
      <span class="chip"><span aria-hidden="true" style="display:inline-block;width:9px;height:9px;border-radius:2px;background:var(--color-surface-muted)"></span>
        no open finding</span>
    </div>
    <p class="subtle" style="font-size:12px;margin:6px 0 0">
      Showing ${fmt(treemap.shown)} of ${fmt(treemap.total_hosts)} hosts. Size is ${treemap.size_basis}; colour is ${treemap.colour_basis}.</p>
    <${Data} columns=${[{ key: 'env', label: 'Environment' }, { key: 'hosts', label: 'Hosts', align: 'right' },
      { key: 'endpoints', label: 'Endpoints', align: 'right' }]}
      rows=${treemap.groups.map((g) => ({
        env: g.label, hosts: fmt(g.children.length),
        endpoints: fmt(g.children.reduce((s, c) => s + c.size, 0)),
      }))} />
  </div>`;
}

// ── Host bubble ──────────────────────────────────────────────────────────────

export function BubbleChart({ bubble }) {
  const width = 640, height = 340, left = 46, bottom = 40, top = 12, right = 44;
  const pts = bubble.points;
  if (!pts.length) return html`<p class="subtle">No hosts in this run.</p>`;
  const xMax = Math.max(1, ...pts.map((p) => p.x));
  const yMax = Math.max(1, ...pts.map((p) => p.y));
  const sMax = Math.max(1, ...pts.map((p) => p.size));
  const px0 = (v) => left + ((width - left - right) * v) / xMax;
  const py0 = (v) => height - bottom - ((height - top - bottom) * v) / yMax;
  // Size on a log scale, capped: one huge host must not swallow the rest.
  const radius = (s) => 3 + 8 * Math.sqrt(Math.log1p(s) / Math.log1p(sMax));
  // Hosts with the same exposed ports and findings sit on one spot. Fan them out in a small spiral.
  const seen = new Map();
  const placed = pts.map((p) => {
    const key = `${p.x}:${p.y}`;
    const k = seen.get(key) || 0;
    seen.set(key, k + 1);
    const angle = k * 2.4, dist = k === 0 ? 0 : 5 + 3 * k;
    return { ...p, cx: px0(p.x) + Math.cos(angle) * dist, cy: py0(p.y) + Math.sin(angle) * dist, r: radius(p.size) };
  });
  const clampX = (v, r) => Math.min(width - right - r, Math.max(left + r, v));
  const clampY = (v, r) => Math.min(height - bottom - r, Math.max(top + r, v));
  // Labels for the most important hosts, skipping any that would sit on another label.
  const boxes = [];
  // A label goes to the right of its bubble, or to the left when the right side has no room.
  const labelAt = (p) => {
    const text = fitLabel(p.host, 170, 10) || '';
    const w = text.length * 5.8;
    const cx = clampX(p.cx, p.r), y = clampY(p.cy, 0) + 4;
    const right = cx + p.r + 3;
    const flip = right + w > width - 4;
    const x = flip ? cx - p.r - 3 - w : right;
    return { text, x, y, x1: x, x2: x + w, y1: y - 9, y2: y + 3 };
  };
  const labelled = [...placed].sort((a, b) => b.y * b.size - a.y * a.size).filter((p) => {
    const box = labelAt(p);
    const text = box.text;
    if (!text || boxes.some((b) => box.x1 < b.x2 && box.x2 > b.x1 && box.y1 < b.y2 && box.y2 > b.y1)) return false;
    boxes.push(box);
    return boxes.length <= 8;
  });
  const ticks = xMax <= 6 ? Array.from({ length: xMax + 1 }, (_, i) => i)
    : [0, Math.round(xMax / 2), xMax];

  return html`<div>
    <svg viewBox=${`0 0 ${width} ${height}`} role="img"
         aria-label="Hosts: exposed ports across, open findings up, endpoints as size"
         style="width:100%;display:block">
      <line x1=${left} y1=${height - bottom} x2=${width - right} y2=${height - bottom} stroke="var(--color-border)" />
      <line x1=${left} y1=${top} x2=${left} y2=${height - bottom} stroke="var(--color-border)" />
      ${ticks.map((t) => html`<text x=${px0(t)} y=${height - bottom + 16} font-size="11" text-anchor="middle"
        fill="var(--color-text-subtle)">${t}</text>`)}
      <text x=${(left + width - right) / 2} y=${height - 6} font-size="11" text-anchor="middle"
        fill="var(--color-text-subtle)">${bubble.x_basis}</text>
      <text x="12" y=${(top + height - bottom) / 2} font-size="11" fill="var(--color-text-subtle)"
        transform=${`rotate(-90 12 ${(top + height - bottom) / 2})`} text-anchor="middle">${bubble.y_basis}</text>
      ${placed.map((p) => html`<circle cx=${clampX(p.cx, p.r)} cy=${clampY(p.cy, p.r)} r=${p.r}
        fill=${(p.severity && SEVERITY_TOKEN[p.severity]) || 'var(--color-text-subtle)'}
        fill-opacity="0.55" stroke="var(--color-surface)" stroke-width="1.5">
        <title>${p.host}: ${p.x} exposed ports, ${p.y} open findings, ${p.size} endpoints</title></circle>`)}
      ${labelled.map((p) => { const l = labelAt(p); return html`<text x=${l.x} y=${l.y} font-size="10"
        fill="var(--color-text)" stroke="var(--color-surface)" stroke-width="3"
        paint-order="stroke">${l.text}</text>`; })}
    </svg>
    <p class="subtle" style="font-size:12px;margin:6px 0 0">
      Showing ${fmt(pts.length)} of ${fmt(bubble.total_hosts)} hosts. Circle size is ${bubble.size_basis}: the scan records no traffic.</p>
    <${Data} columns=${[{ key: 'host', label: 'Host' }, { key: 'x', label: 'Exposed ports', align: 'right' },
      { key: 'y', label: 'Open findings', align: 'right' }, { key: 'size', label: 'Endpoints', align: 'right' }]}
      rows=${pts.map((p) => ({ host: p.host, x: fmt(p.x), y: fmt(p.y), size: fmt(p.size) }))} />
  </div>`;
}

// ── Port exposure ────────────────────────────────────────────────────────────

export function PortChart({ ports, previousLabel }) {
  if (!ports.available) return html`<p class="subtle">No port data for this run.</p>`;
  const rows = ports.rows.map((r) => ({
    label: `${r.port}${r.category ? ` · ${r.category}` : ''}`,
    value: r.hosts,
    previous: r.previous_hosts,
  }));
  return html`<div>
    <${RankedBars} rows=${rows} valueKey="value" labelKey="label" secondary="previous"
      colour=${SERIES[0]} />
    <p class="subtle" style="font-size:12px;margin:6px 0 0">
      Hosts serving each port. The second figure is ${previousLabel ? `the ${previousLabel} run` : 'the previous run'}.</p>
  </div>`;
}

// ── The whole set, loaded for one run ───────────────────────────────────────

export function DashboardCharts({ run, project }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    setData(null);
    setError(null);
    const q = new URLSearchParams();
    if (run) q.set('run', run);
    if (project) q.set('project', project);
    authFetch(`/api/visuals?${q}`)
      .then((r) => r.json())
      .then((d) => (d.error ? setError(d.error) : setData(d)))
      .catch((e) => setError(e.message));
  }, [run, project]);

  if (error) return null;
  if (!data) return html`<div class="loading">Loading charts…</div>`;

  const prevLabel = data.previous_run ? data.previous_run.label : null;
  return html`<div class="dashboard-charts">
    <${Panel} title="Posture at a glance"
        note=${prevLabel ? `This run against ${prevLabel}, the dashed shape. Higher is better on every axis.`
          : 'Higher is better on every axis. Shown once a previous run exists for comparison.'}>
      <${RadarChart} current=${data.radar.current}
        previous=${data.radar.previous} />
    </${Panel}>

    <${Panel} title="Where the findings went"
        note=${prevLabel ? `From ${prevLabel} to this run.` : 'Needs a previous run to compare with.'}>
      <${FlowChart} flow=${data.flow} previousLabel=${prevLabel} />
    </${Panel}>

    <${AgeChart} age=${data.age} />
    <${ScanHealth} health=${data.scan_health} />

    <${Panel} title="Hosts by environment"
        note="Each box is a host, sized by its endpoints and coloured by its worst open finding.">
      <${TreeMap} treemap=${data.treemap} />
    </${Panel}>

    <${Panel} title="Exposure against risk"
        note="Each circle is a host: further right exposes more ports, higher has more open findings.">
      <${BubbleChart} bubble=${data.bubble} />
    </${Panel}>

    <${Panel} title="Ports exposed"
        note="How many hosts serve each port, this run against the previous one.">
      <${PortChart} ports=${data.ports} previousLabel=${prevLabel} />
    </${Panel}>
  </div>`;
}
