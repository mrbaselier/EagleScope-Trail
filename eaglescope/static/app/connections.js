// Discovery Graph: one map of how the estate's hosts, IP addresses and shared
// certificates connect. Reads `/api/graph/map`, which only uses data the scan
// already stored, so drawing the map never touches the network.
//
// The layout is a small force-directed placement written here, not a library:
// the SPA ships no bundler and no npm. It is deterministic (the same data gives
// the same picture) and it is capped by the server's node limit, because past a
// few hundred nodes any force layout turns into a smear.

import { h } from 'preact';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import htm from 'htm';
import { store } from './store.js';
import { DEVICE_LABELS } from './devices.js';
import { num } from './lib.js';

const html = htm.bind(h);

const WIDTH = 900;
const HEIGHT = 560;
const LIMITS = [150, 300, 600, 1000];

const RELATIONS = {
  resolves_to: { label: 'resolves to', stroke: 'var(--color-text-subtle)', dash: null },
  cname: { label: 'CNAME to', stroke: 'var(--series-4)', dash: '5 3' },
  reverse_dns: { label: 'reverse DNS name', stroke: 'var(--series-3)', dash: '1 3' },
  shares_cert: { label: 'shares certificate', stroke: 'var(--series-5)', dash: null },
};

const SEVERITY_FILL = {
  critical: 'var(--status-critical)',
  high: 'var(--status-high)',
  medium: 'var(--status-medium)',
  low: 'var(--status-low)',
};

const GAP = 36;
const PAD = 24;

/** Connected groups of node indices, largest first. */
function groupsOf(nodes, edges) {
  const index = new Map(nodes.map((node, i) => [node.id, i]));
  const adjacent = nodes.map(() => []);
  for (const edge of edges) {
    const a = index.get(edge.source);
    const b = index.get(edge.target);
    if (a === undefined || b === undefined || a === b) continue;
    adjacent[a].push(b);
    adjacent[b].push(a);
  }
  const seen = new Array(nodes.length).fill(false);
  const groups = [];
  for (let start = 0; start < nodes.length; start += 1) {
    if (seen[start]) continue;
    const group = [];
    const queue = [start];
    seen[start] = true;
    while (queue.length) {
      const current = queue.shift();
      group.push(current);
      for (const next of adjacent[current]) {
        if (!seen[next]) { seen[next] = true; queue.push(next); }
      }
    }
    groups.push(group);
  }
  groups.sort((x, y) => y.length - x.length);
  return { groups, index };
}

/** Force-directed placement of one group inside a w x h box. */
function placeGroup(members, nodes, edges, index, w, h) {
  const count = members.length;
  const local = new Map(members.map((nodeIndex, i) => [nodeIndex, i]));
  const pos = members.map((_, i) => {
    const angle = (i / Math.max(count, 1)) * Math.PI * 2;
    return {
      x: w / 2 + Math.cos(angle) * w * 0.3,
      y: h / 2 + Math.sin(angle) * h * 0.3,
      dx: 0,
      dy: 0,
    };
  });
  const groupEdges = [];
  for (const edge of edges) {
    const a = local.get(index.get(edge.source));
    const b = local.get(index.get(edge.target));
    if (a !== undefined && b !== undefined && a !== b) groupEdges.push([a, b]);
  }
  const k = Math.sqrt((w * h) / Math.max(count, 1)) * 0.9;
  const iterations = count > 200 ? 120 : 200;
  let temperature = Math.max(w, h) / 8;

  for (let step = 0; step < iterations; step += 1) {
    for (const p of pos) { p.dx = 0; p.dy = 0; }
    for (let i = 0; i < count; i += 1) {
      for (let j = i + 1; j < count; j += 1) {
        const dx = pos[i].x - pos[j].x;
        const dy = pos[i].y - pos[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy) + 0.01;
        const force = (k * k) / dist;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        pos[i].dx += fx; pos[i].dy += fy;
        pos[j].dx -= fx; pos[j].dy -= fy;
      }
    }
    for (const [a, b] of groupEdges) {
      const dx = pos[a].x - pos[b].x;
      const dy = pos[a].y - pos[b].y;
      const dist = Math.sqrt(dx * dx + dy * dy) + 0.01;
      const force = (dist * dist) / k;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      pos[a].dx -= fx; pos[a].dy -= fy;
      pos[b].dx += fx; pos[b].dy += fy;
    }
    for (const p of pos) {
      const dist = Math.sqrt(p.dx * p.dx + p.dy * p.dy) + 0.01;
      const move = Math.min(dist, temperature);
      p.x += (p.dx / dist) * move;
      p.y += (p.dy / dist) * move;
      p.x = Math.min(w - PAD, Math.max(PAD, p.x));
      p.y = Math.min(h - PAD, Math.max(PAD, p.y));
    }
    temperature *= 0.96;
  }
  return pos;
}

/**
 * Place every node. Each connected group is laid out on its own, then the
 * groups are packed into rows. A small address with its three hosts stays a
 * tight cluster instead of being flung to the edges of one big canvas, and the
 * canvas grows to fit whatever the packing needs.
 */
export function layoutGraph(nodes, edges) {
  const { groups, index } = groupsOf(nodes, edges);
  const boxes = groups.map((members) => {
    const side = Math.max(160, 64 * Math.sqrt(members.length));
    const w = side;
    const h = Math.max(120, side * 0.75);
    return { members, w, h, pos: placeGroup(members, nodes, edges, index, w, h) };
  });

  const rowLimit = Math.max(WIDTH, ...boxes.map((b) => b.w + 2 * GAP));
  const positions = new Array(nodes.length);
  let x = GAP;
  let y = GAP;
  let rowHeight = 0;
  let maxX = 0;
  for (const box of boxes) {
    if (x + box.w + GAP > rowLimit && x > GAP) {
      x = GAP;
      y += rowHeight + GAP;
      rowHeight = 0;
    }
    box.members.forEach((nodeIndex, i) => {
      positions[nodeIndex] = { x: x + box.pos[i].x, y: y + box.pos[i].y };
    });
    x += box.w + GAP;
    rowHeight = Math.max(rowHeight, box.h);
    maxX = Math.max(maxX, x);
  }
  return {
    positions,
    width: Math.max(WIDTH, maxX),
    height: Math.max(HEIGHT, y + rowHeight + GAP),
  };
}

function nodeLabelOf(node) {
  return node.label || node.key || node.id;
}

function NodeShape({ node, x, y, dim, onSelect, onGrab, selected }) {
  const opacity = dim ? 0.15 : 1;
  const common = {
    onClick: (event) => { event.stopPropagation(); onSelect(node.id); },
    onPointerDown: onGrab,
    style: `cursor:grab;opacity:${opacity};touch-action:none`,
  };
  const title = html`<title>${nodeLabelOf(node)}</title>`;
  const ring = selected ? 'var(--color-text)' : 'var(--color-surface)';

  if (node.kind === 'ip') {
    return html`<rect ...${common} x=${x - 5} y=${y - 5} width="10" height="10"
      fill="var(--series-1)" stroke=${ring} stroke-width=${selected ? 2 : 1}>${title}</rect>`;
  }
  if (node.kind === 'cert') {
    const points = `${x},${y - 7} ${x + 7},${y + 5} ${x - 7},${y + 5}`;
    return html`<polygon ...${common} points=${points}
      fill="var(--series-5)" stroke=${ring} stroke-width=${selected ? 2 : 1}>${title}</polygon>`;
  }
  // Hosts: coloured by worst severity, grey when they are only a CNAME target.
  const radius = 5 + Math.min(5, node.endpoints || 0);
  const fill = !node.in_scope
    ? 'var(--color-text-subtle)'
    : (SEVERITY_FILL[node.severity] || 'var(--color-primary)');
  return html`<circle ...${common} cx=${x} cy=${y} r=${radius}
    fill=${fill} stroke=${ring} stroke-width=${selected ? 2 : 1}>${title}</circle>`;
}

function Legend() {
  const swatch = (content, label) => html`<span class="subtle"
    style="display:inline-flex;align-items:center;gap:6px;margin-right:var(--space-4);font-size:12px">
    ${content}${label}</span>`;
  return html`<div style="display:flex;flex-wrap:wrap;align-items:center;margin:6px 0 10px">
    ${swatch(html`<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--status-critical)"></span>`, 'Host, worst finding critical or high')}
    ${swatch(html`<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--color-primary)"></span>`, 'Host, no serious finding')}
    ${swatch(html`<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--color-text-subtle)"></span>`, 'Name outside the scan')}
    ${swatch(html`<span style="display:inline-block;width:10px;height:10px;background:var(--series-1)"></span>`, 'IP address')}
    ${swatch(html`<span style="display:inline-block;width:0;height:0;border-left:6px solid transparent;border-right:6px solid transparent;border-bottom:10px solid var(--series-5)"></span>`, 'Certificate')}
    ${Object.entries(RELATIONS).map(([key, rel]) => swatch(
      html`<svg width="22" height="8" aria-hidden="true"><line x1="0" y1="4" x2="22" y2="4" stroke=${rel.stroke} stroke-width="2" stroke-dasharray=${rel.dash || ''} /></svg>`,
      rel.label,
    ))}
  </div>`;
}

function Details({ node, edges, nodesById, onSelect, onClear }) {
  const links = edges.filter((e) => e.source === node.id || e.target === node.id).map((e) => {
    const otherId = e.source === node.id ? e.target : e.source;
    return { rel: e.rel, other: nodesById.get(otherId) };
  }).filter((l) => l.other);
  return html`<div class="card" style="padding:12px;min-width:240px">
    <div class="subtle" style="font-size:11px;text-transform:uppercase;letter-spacing:0.06em">
      ${node.kind === 'ip' ? 'IP address' : node.kind === 'cert' ? 'Certificate' : 'Host'}
    </div>
    <div style="font-family:var(--font-mono);font-size:13px;word-break:break-all;margin:4px 0 8px">${nodeLabelOf(node)}</div>
    ${node.kind === 'host' && node.device ? html`<div class="subtle" style="font-size:12px;margin-bottom:4px">
      Type: <strong>${DEVICE_LABELS[node.device] || node.device}</strong></div>` : null}
    ${node.kind === 'host' ? html`<div class="subtle" style="font-size:12px">
      Risk ${node.risk ?? 0}${node.severity ? ` · worst finding ${node.severity}` : ''}
      ${node.endpoints ? ` · ${num(node.endpoints)} endpoint(s)` : ''}
      ${node.in_scope === false ? ' · only seen as a CNAME target' : ''}
    </div>` : null}
    ${node.kind === 'ip' && node.ptr ? html`<div class="subtle" style="font-size:12px">Reverse DNS: ${node.ptr}</div>` : null}
    ${node.kind === 'cert' ? html`<div class="subtle" style="font-size:12px">Presented by ${num(node.hosts || 0)} host(s)</div>` : null}
    <div style="margin-top:var(--space-3);font-size:12px"><strong>${num(links.length)} connection(s)</strong></div>
    <div style="max-height:260px;overflow:auto;margin-top:var(--space-1)">
      ${links.map((l) => html`<div style="font-size:12px;padding:3px 0;border-bottom:1px solid var(--color-border)">
        <span class="subtle">${(RELATIONS[l.rel] || {}).label || l.rel}</span>
        <a href="#" onClick=${(e) => { e.preventDefault(); onSelect(l.other.id); }}
          style="font-family:var(--font-mono);margin-left:6px">${nodeLabelOf(l.other)}</a>
      </div>`)}
    </div>
    <button class="btn btn-sm" style="margin-top:var(--space-3)" onClick=${onClear}>Clear selection</button>
  </div>`;
}

export function ConnectionGraph({ run, project }) {
  const [limit, setLimit] = useState(300);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [selectedId, setSelectedId] = useState(null);
  const [allLabels, setAllLabels] = useState(false);
  // Only devices (appliances, remote access, databases and so on) and the connections between them.
  const [devicesOnly, setDevicesOnly] = useState(false);
  const [zoom, setZoom] = useState(1);
  // Nodes the user has dragged, in the map's own coordinates. Cleared when the map reloads.
  const [moved, setMoved] = useState({});
  const drag = useRef(null);
  // Set when a drag ends, so the click that follows it does not also select the node.
  const afterDrag = useRef(false);

  useEffect(() => {
    setData(null);
    setError(null);
    setSelectedId(null);
    setMoved({});
    store.graphMap(run, project, limit, devicesOnly).then(setData).catch((e) => setError(e.message));
  }, [run, project, limit, devicesOnly]);

  const layout = useMemo(
    () => (data ? layoutGraph(data.nodes, data.edges) : null),
    [data],
  );

  if (error) return html`<p class="subtle">${error}</p>`;
  if (!data) return html`<p class="subtle">Drawing the connection map…</p>`;

  const positions = layout.positions;
  const width = layout.width;
  const height = layout.height;
  const pos = (id) => moved[id] || positions[indexById.get(id)];

  // Dragging: the pointer's screen position, undone through the zoom, becomes the node's position.
  const toMap = (event) => {
    // The event may come from a node, so the map itself is the element that converts coordinates.
    const svg = event.currentTarget.ownerSVGElement || event.currentTarget;
    const point = svg.createSVGPoint();
    point.x = event.clientX;
    point.y = event.clientY;
    const p = point.matrixTransform(svg.getScreenCTM().inverse());
    return { x: (p.x - width / 2) / zoom + width / 2, y: (p.y - height / 2) / zoom + height / 2 };
  };
  const onPointerMove = (event) => {
    const d = drag.current;
    if (!d) return;
    const p = toMap(event);
    if (Math.abs(p.x - d.start.x) + Math.abs(p.y - d.start.y) > 3) d.moved = true;
    setMoved((prev) => ({ ...prev, [d.id]: p }));
  };
  const endDrag = () => {
    if (drag.current && drag.current.moved) afterDrag.current = true;
    drag.current = null;
  };
  const nodesById = new Map(data.nodes.map((n) => [n.id, n]));
  const indexById = new Map(data.nodes.map((n, i) => [n.id, i]));
  const selected = selectedId ? nodesById.get(selectedId) : null;
  const neighbours = new Set();
  if (selectedId) {
    neighbours.add(selectedId);
    for (const e of data.edges) {
      if (e.source === selectedId) neighbours.add(e.target);
      if (e.target === selectedId) neighbours.add(e.source);
    }
  }

  // An empty map (for example, "Devices only" with no devices) keeps the toolbar, so the filter can be undone.
  const empty = !data.nodes.length;
  const emptyNote = devicesOnly
    ? 'No devices in this run. Untick "Devices only" to see every host, address and certificate.'
    : 'No hosts, addresses or certificates are linked yet. The map is built from the DNS and TLS data a scan collects, so it fills in once a scan has run with those steps available.';

  // Labels on every node would pile up on a large map. Show names for the hubs
  // (three or more connections) and for whatever is selected and its neighbours.
  // "Show all labels" puts a name on every node, for when the names matter more than the clutter.
  const labelled = (node) => allLabels || (selectedId
    ? neighbours.has(node.id)
    : (node.degree || 0) >= 3);

  return html`<div>
    <div style="display:flex;flex-wrap:wrap;gap:var(--space-3);align-items:center;margin-bottom:6px">
      <span class="subtle" style="font-size:12px">Largest map</span>
      <select class="input" value=${limit} onChange=${(e) => setLimit(Number(e.target.value))}>
        ${LIMITS.map((n) => html`<option value=${n}>${num(n)} nodes</option>`)}
      </select>
      <span class="subtle" style="font-size:12px">
        ${num(data.nodes.length)} nodes · ${num(data.edges.length)} connections
      </span>
      <label class="subtle" style="font-size:12px;display:inline-flex;gap:6px;align-items:center">
        <input type="checkbox" checked=${allLabels} onChange=${(e) => setAllLabels(e.target.checked)} />
        Show all labels
      </label>
      <label class="subtle" style="font-size:12px;display:inline-flex;gap:6px;align-items:center"
        title="Only hosts that are devices (not plain web sites), and the connections between them">
        <input type="checkbox" checked=${devicesOnly} onChange=${(e) => setDevicesOnly(e.target.checked)} />
        Devices only
      </label>
      <span style="flex:1"></span>
      <button class="btn btn-sm" onClick=${() => setZoom((z) => Math.min(3, z * 1.25))}>+</button>
      <button class="btn btn-sm" onClick=${() => setZoom((z) => Math.max(0.5, z / 1.25))}>−</button>
      <button class="btn btn-sm" onClick=${() => { setZoom(1); setMoved({}); }}>Reset</button>
    </div>
    ${data.truncated ? html`<div class="subtle" style="font-size:12px;margin-bottom:6px">
      Showing the ${num(data.nodes.length)} most important of ${num(data.total_nodes)} nodes —
      in-scope hosts first, then by risk. Raise the limit to see more; very large maps
      take longer to lay out.
    </div>` : null}
    ${empty ? html`<div class="banner info" style="margin:0"><span>ℹ</span><div>${emptyNote}</div></div>` : html`<${Legend} />
    <div style="display:grid;grid-template-columns:minmax(0,1fr) auto;gap:var(--space-3);align-items:start">
      <svg viewBox=${`0 0 ${width} ${height}`} role="img" aria-label="Connection map"
        onPointerMove=${onPointerMove} onPointerUp=${endDrag} onPointerLeave=${endDrag}
        onClick=${() => setSelectedId(null)}
        style="width:100%;height:auto;background:var(--color-surface);border:1px solid var(--color-border);border-radius:8px">
        <g transform=${`translate(${width / 2} ${height / 2}) scale(${zoom}) translate(${-width / 2} ${-height / 2})`}>
          ${data.edges.map((e, i) => {
            const a = pos(e.source);
            const b = pos(e.target);
            if (!a || !b) return null;
            const rel = RELATIONS[e.rel] || RELATIONS.resolves_to;
            const dim = selectedId && !(e.source === selectedId || e.target === selectedId);
            return html`<line key=${i} x1=${a.x} y1=${a.y} x2=${b.x} y2=${b.y}
              stroke=${rel.stroke} stroke-width="1.4" stroke-dasharray=${rel.dash || ''}
              opacity=${dim ? 0.08 : 0.7} />`;
          })}
          ${data.nodes.map((node) => {
            const p = pos(node.id);
            const dim = selectedId && !neighbours.has(node.id);
            return html`<g key=${node.id}>
              <${NodeShape} node=${node} x=${p.x} y=${p.y} dim=${dim}
                selected=${node.id === selectedId}
                onSelect=${(id) => {
                  if (afterDrag.current) { afterDrag.current = false; return; }
                  setSelectedId(id);
                }}
                onGrab=${(event) => {
                  event.stopPropagation();
                  afterDrag.current = false;
                  drag.current = { id: node.id, start: toMap(event), moved: false };
                }} />
              ${labelled(node) ? html`<text x=${p.x + 9} y=${p.y + 3} font-size="10"
                fill="var(--color-text)" style="pointer-events:none;opacity:${dim ? 0.15 : 1}">
                ${nodeLabelOf(node)}</text>` : null}
            </g>`;
          })}
        </g>
      </svg>
      ${selected ? html`<${Details} node=${selected} edges=${data.edges}
        nodesById=${nodesById} onSelect=${(id) => setSelectedId(id)}
        onClear=${() => setSelectedId(null)} />` : html`<div class="subtle" style="font-size:12px;max-width:240px">
        Click a host, address or certificate to see what it connects to. Hosts that share an
        address or a certificate sit together on the map.
      </div>`}
    </div>`}
  </div>`;
}
