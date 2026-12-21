// The query legend: what the search bar understands, written out, with examples
// that can be clicked into the bar, and the columns that can be searched.
//
// The syntax here must match parseOmnibox in lib.js and product: in
// query/products.py. Change them together.

import { h } from 'preact';
import { useState } from 'preact/hooks';
import htm from 'htm';

const html = htm.bind(h);

export const SYNTAX = [
  {
    pattern: 'word',
    what: 'Free text. Matches the host, title, IP address, URL, server and technology.',
    example: 'login',
  },
  {
    pattern: 'column:value',
    what: 'Text columns contain the value; choice columns match it. Column names are shown below.',
    example: 'env:prod',
  },
  {
    pattern: 'column:"two words"',
    what: 'Quotes keep a value with spaces together.',
    example: 'title:"sign in"',
  },
  {
    pattern: 'column:value column:other',
    what: 'The same column twice is OR: either value. Different columns are AND: both must hold.',
    example: 'env:prod env:staging',
  },
  {
    pattern: 'column:!value  or  -column:value',
    what: 'Leaves the value out.',
    example: '-env:prod',
  },
  {
    pattern: 'column>=n   column<=n   column>n   column<n',
    what: 'Number comparison for numeric columns.',
    example: 'risk_score>=45',
  },
  {
    pattern: 'flag  or  -flag',
    what: 'A yes/no column: the bare name means yes, a minus means no.',
    example: 'no_waf',
  },
  {
    pattern: 'product:NAME  with an optional version',
    what: 'Software on the endpoint and its version. Operators: = != >= <= > <. Several values for one product must hold on the same software row. Full syntax: manual, section 7.',
    example: 'product:PHP>=7.4',
  },
  {
    pattern: 'product:!NAME',
    what: 'Endpoints that do not run that product.',
    example: 'product:!WordPress',
  },
];

// What clicking a column name puts in the bar.
function startFor(column) {
  if (column.filter === 'bool') return column.key;
  if (column.filter === 'range') return `${column.key}>=`;
  return `${column.key}:`;
}

export function QueryLegend({ columns, groups, onInsert, onClose }) {
  const [search, setSearch] = useState('');
  const needle = search.trim().toLowerCase();

  const searchable = (columns || []).filter((c) => c.filter && (!needle
    || c.label.toLowerCase().includes(needle) || c.key.toLowerCase().includes(needle)));
  const byGroup = {};
  for (const col of searchable) (byGroup[col.group] = byGroup[col.group] || []).push(col);
  const orderedGroups = Object.keys(byGroup).sort(
    (a, b) => ((groups && groups[a] && groups[a].order) || 99)
      - ((groups && groups[b] && groups[b].order) || 99));

  return html`<div class="banner info" style="margin:6px 0 10px;display:block">
    <div style="display:flex;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)">
      <strong>How to search</strong>
      <span class="subtle" style="font-size:12px">Words are AND across columns and OR
        within one column. Press Enter to apply. Click an example to add it to the bar.</span>
      <span class="spacer"></span>
      <button class="btn btn-sm" onClick=${onClose}>Close</button>
    </div>

    <table class="plain" style="width:100%"><tbody>
      ${SYNTAX.map((row) => html`<tr>
        <td style="white-space:nowrap;padding-right:14px"><code>${row.pattern}</code></td>
        <td style="padding-right:14px">${row.what}</td>
        <td style="white-space:nowrap"><button class="chip" title="Add to the search bar"
          onClick=${() => onInsert(row.example)}>${row.example}</button></td>
      </tr>`)}
    </tbody></table>

    <div style="margin-top:var(--space-3);display:flex;align-items:center;gap:var(--space-2)">
      <strong>Searchable columns</strong>
      <input class="input" placeholder="Find a column…" value=${search}
        style="max-width:240px"
        onInput=${(e) => setSearch(e.target.value)} />
      <span class="subtle" style="font-size:12px">Click a column to start a condition on it.</span>
    </div>
    ${orderedGroups.length ? orderedGroups.map((group) => html`<div style="margin-top:var(--space-2)">
      <div class="subtle" style="font-size:11px;text-transform:uppercase;letter-spacing:.04em">
        ${(groups && groups[group] && groups[group].label) || group}</div>
      <div class="chip-list" style="margin-top:var(--space-1)">
        ${byGroup[group].map((col) => html`<button class="chip" title=${col.description || col.label}
          onClick=${() => onInsert(startFor(col))}>${col.label}
          <span class="subtle" style="font-size:11px">${startFor(col)}</span></button>`)}
      </div>
    </div>`) : html`<p class="subtle">No column matches “${search}”.</p>`}
  </div>`;
}
