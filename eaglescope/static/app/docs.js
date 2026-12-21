// The Docs page: the documents shipped with this installation, read in the browser.
// The server renders each one from its Markdown file and only ids on its list can be opened.

import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { store } from './store.js';

const html = htm.bind(h);

export function DocsView() {
  const [docs, setDocs] = useState(null);
  const [open, setOpen] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    store.docs().then((r) => setDocs(r.docs || [])).catch((e) => setError(e.message));
  }, []);

  const read = (id) => {
    setError(null);
    store.doc(id).then(setOpen).catch((e) => setError(e.message));
  };

  return html`<div class="view-scroll">
    <div class="card" style="margin-bottom:var(--space-4)">
      <h3>Docs</h3>
      <p class="subtle" style="margin:0 0 var(--space-3);max-width:720px">
        The documents for this installation. They are the versions shipped with EagleScope.</p>
      ${error && html`<div class="banner error" style="margin-bottom:var(--space-3)">${error}</div>`}
      <div style="display:flex;gap:var(--space-2);flex-wrap:wrap">
        ${(docs || []).map((d) => html`<button key=${d.id}
          class=${open && open.id === d.id ? 'btn btn-primary' : 'btn'}
          onClick=${() => read(d.id)}>${d.title}</button>`)}
      </div>
    </div>
    ${open && html`<article class="card doc-body" style="max-width:900px"
      dangerouslySetInnerHTML=${{ __html: open.html }} />`}
  </div>`;
}
