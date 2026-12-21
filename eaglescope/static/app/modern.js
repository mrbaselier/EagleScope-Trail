// The modern shell: a grouped sidebar, a page header, a command palette, and the same
// views underneath. Every page the classic layout reaches is listed here, so nothing
// is lost by switching. Navigation goes through the same `navigate` as classic, so
// hash routes and page state behave identically.

import { h } from 'preact';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import htm from 'htm';
import { Help } from './help.js';
import { ThemeToggle } from './theme.js';
import { SettingsLink } from './settings.js';
import { store } from './store.js';
import { edition, isPro } from './edition.js';

const html = htm.bind(h);

// Each item: [tab id, label, icon, one-line description, help topic].
// Groups are arranged by the question a reader arrives with, not by how the code is split.
export const GROUPS = [
  {
    id: 'overview', label: 'Overview',
    items: [
      ['overview', 'Overview', 'home', 'The headline: what needs attention and why.', 'section.summary'],
      ['verify-agreements', 'Agreements', 'doc', 'Signed scope that a check or a scan needs before it runs.', 'section.verify'],
      ['docs', 'Docs', 'book', 'The manual, the upgrade manual, Data Security and the changelog.', 'section.summary'],
    ],
  },
  {
    id: 'easm', label: 'EASM',
    items: [
      ['exec', 'Asset Overview', 'grid', 'Every asset, worst risk first, with filters and the query bars.', 'section.summary'],
      ['technology', 'Software', 'box', 'Which products and versions were found, and where.', 'section.summary'],
      ['easm-reports', 'EASM Reports', 'layers', 'The external attack surface as one management report: status, risk, exposure and devices.', 'section.summary'],
    ],
  },
  {
    id: 'findings', label: 'Findings',
    items: [
      ['findings', 'All issues', 'alert', 'Every finding, grouped by rule, with the fix.', 'section.fix'],
      ['gallery', 'Screenshots', 'image', 'Screenshots of each page, riskiest first.', 'section.fix'],
      ['changes', 'Since last scan', 'diff', 'What appeared, changed, or went away since the last scan.', 'section.changed'],
      ['discovered', 'Newly discovered', 'radar', 'Names and addresses that no earlier scan had seen.', 'section.changed'],
    ],
  },
  {
    id: 'scanning', label: 'Scanning',
    items: [
      ['runs', 'Scans & projects', 'layers', 'Start a scan, and manage projects and their history.', 'section.data'],
      ['schedule-summary', 'Schedules', 'calendar', 'Recurring scans and when each one runs next.', 'section.schedules'],
      ['coverage', 'What was collected', 'check', 'What each scan could and could not see.', 'section.data'],
      ['methodology', 'How scoring works', 'book', 'How each score is built, rule by rule.', 'section.data'],
    ],
  },
  {
    id: 'security', label: 'Security Scan',
    items: [
      ['security-quick', 'QuickScan', 'shield', 'A quick baseline check on top of the regular scan: Nmap and OWASP ZAP on one domain. Report as JSON and PDF.', 'section.security'],
      ['security-advanced', 'AdvancedScan', 'shield', 'The Advanced Scan feature uses AI-powered security scanning and may transmit technical information from your environment to external AI service providers. Please refer to the Data Security and Privacy document for details about the data involved and the applicable processing arrangements.\n\nAlthough our AI providers state that they do not retain or use submitted content for model training, their data-handling practices and infrastructure are outside EagleScope\'s direct control. Depending on the provider and its processing arrangements, certain data, including metadata, may be retained, and information may be processed or transferred outside the European Economic Area (EEA).\n\nPlease review the relevant provider information and assess whether enabling AI-powered features is appropriate for your organisation and its data protection requirements.', 'section.security'],
      ['security-reports', 'Security Scan Reports', 'layers', 'QuickScan and AdvancedScan reports: view, download or remove.', 'section.security'],
    ],
  },
  {
    id: 'verify', label: 'Specific Testing (Nuclei)',
    items: [
      ['verify-run', 'Run checks', 'play', 'Confirm a finding with a targeted, gated check.', 'section.verify'],
      ['verify-history', 'History', 'clock', 'Past checks, what they found, and who ran them.', 'section.verify'],
      ['verify-templates', 'Templates', 'code', 'The checks available, and how each one is gated.', 'section.verify'],
    ],
  },
];

// Pages that are reachable but not in the sidebar, as in the classic layout.
export const EXTRA_TABS = { overview: ['Overview', 'The first page the brand opens.', 'section.summary'] };

const ICON = {
  home: 'M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  box: 'M21 16V8l-9-5-9 5v8l9 5 9-5zM3.3 7.5L12 12.5l8.7-5M12 22V12.5',
  alert: 'M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z',
  image: 'M3 5h18v14H3zM3 16l5-5 4 4 3-3 6 6M9 9.5h.01',
  diff: 'M12 3v18M5 8l-2 2 2 2M19 8l2 2-2 2M3 10h4M17 10h4',
  radar: 'M12 12m-9 0a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 12m-5 0a5 5 0 1 0 10 0a5 5 0 1 0-10 0M12 12l6-6',
  play: 'M6 4l14 8-14 8z',
  shield: 'M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z',
  clock: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM12 6v6l4 2',
  doc: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h8',
  code: 'M16 18l6-6-6-6M8 6l-6 6 6 6',
  layers: 'M12 2L2 7l10 5 10-5zM2 17l10 5 10-5M2 12l10 5 10-5',
  calendar: 'M3 4h18v18H3zM16 2v4M8 2v4M3 10h18',
  check: 'M9 11l3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11',
  book: 'M4 19.5A2.5 2.5 0 0 1 6.5 17H20V2H6.5A2.5 2.5 0 0 0 4 4.5zM4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5',
  gear: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3',
};

export function Icon({ name }) {
  return html`<svg class="m-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
    <path d=${ICON[name] || ICON.box} /></svg>`;
}

/** Every tab the modern sidebar or palette can open, with its label and description. */
export function modernPages() {
  const pages = {};
  for (const group of GROUPS) {
    for (const [id, label, , description, help] of group.items) {
      pages[id] = { id, label, description, help, group: group.label };
    }
  }
  for (const [id, [label, description, help]] of Object.entries(EXTRA_TABS)) {
    pages[id] = { id, label, description, help, group: 'Overview' };
  }
  return pages;
}

function CommandPalette({ pages, onPick, onClose }) {
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const input = useRef(null);
  useEffect(() => { if (input.current) input.current.focus(); }, []);

  // Every word typed must appear somewhere in the page's label, group or description.
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = pages.filter((p) => {
    const text = `${p.label} ${p.group} ${p.description}`.toLowerCase();
    return words.every((w) => text.includes(w));
  });

  const onKey = (e) => {
    if (e.key === 'Escape') onClose();
    else if (e.key === 'ArrowDown') { e.preventDefault(); setIndex((i) => Math.min(i + 1, matches.length - 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setIndex((i) => Math.max(i - 1, 0)); }
    else if (e.key === 'Enter' && matches[index]) onPick(matches[index].id);
  };

  return html`<div class="m-palette-backdrop" onClick=${onClose}>
    <div class="m-palette" role="dialog" aria-label="Go to a page" onClick=${(e) => e.stopPropagation()}>
      <input ref=${input} class="m-palette-input" placeholder="Go to a page…" value=${query}
        role="combobox" aria-expanded="true" aria-controls="m-palette-list"
        onInput=${(e) => { setQuery(e.target.value); setIndex(0); }} onKeyDown=${onKey} />
      <ul id="m-palette-list" class="m-palette-list" role="listbox">
        ${matches.map((p, i) => html`<li role="option" aria-selected=${i === index}
            class=${i === index ? 'on' : ''} key=${p.id}
            onMouseEnter=${() => setIndex(i)} onClick=${() => onPick(p.id)}>
          <span class="m-palette-label">${p.label}</span>
          <span class="m-palette-group">${p.group}</span>
        </li>`)}
        ${matches.length === 0 ? html`<li class="m-palette-empty">No page matches “${query}”.</li>` : null}
      </ul>
    </div>
  </div>`;
}

/**
 * The frame around every page. `tab` is the active page id ('settings' for Settings).
 * `nav` is false on the setup screen, where no page works yet. `children` is the page body.
 */
// Features the free trial does not include. They are greyed out and open Settings → Licence.
export const LICENCE_LOCKED = new Set(['verify-run', 'verify-history', 'verify-templates',
  'security-quick', 'security-advanced', 'schedule-summary']);

// In EagleScope Trail these are greyed out and cannot be opened. Agreements and the EASM Reports
// page are Pro too, and so is the screenshot gallery, which the Trail does not include.
export const TRAIL_LOCKED = new Set(['verify-agreements', 'verify-run', 'verify-history', 'verify-templates',
  'security-quick', 'security-advanced', 'security-reports', 'easm-reports', 'schedule-summary', 'gallery']);

export function ModernShell({ tab, nav = true, projects = [], project = '', onProject,
                              onNavigate, onBack, children }) {
  const pages = useMemo(modernPages, []);
  const [palette, setPalette] = useState(false);
  const current = pages[tab];
  // Agreements are listed only while the site requires them; when they are off, nothing needs one.
  const [agreementsOn, setAgreementsOn] = useState(true);
  useEffect(() => {
    if (isPro()) edition.pro.proApi.verifyPolicy().then((p) => setAgreementsOn(!!p.agreement_required)).catch(() => {});
  }, []);
  // Null until the licence has loaded; until then nothing is locked, so a licensed user never sees a flash.
  const [licence, setLicence] = useState(null);
  useEffect(() => {
    if (isPro()) edition.pro.proApi.licence().then(setLicence).catch(() => {});
  }, []);
  const locked = (id) => (isPro()
    ? licence !== null && licence.mode !== 'licensed' && LICENCE_LOCKED.has(id)
    : TRAIL_LOCKED.has(id));
  // Settings and the licence are for admins. Other roles see the same greyed items but cannot open Settings.
  const [role, setRole] = useState(null);
  useEffect(() => {
    store.session().then((x) => setRole(x.user ? x.user.role : null)).catch(() => setRole(null));
  }, []);
  const isAdmin = role === 'admin';
  const visibleGroups = GROUPS.map((g) => ({
    ...g, items: g.items.filter(([id]) => id !== 'verify-agreements' || agreementsOn),
  }));

  useEffect(() => {
    const onKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPalette((open) => !open);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const go = (id) => { setPalette(false); onNavigate(id); };
  const title = tab === 'settings' ? 'Settings' : tab === 'account' ? 'My account' : current ? current.label : '';
  const description = tab === 'settings' ? 'The installation: licence, site address, agreements, AI assistant and data.'
    : tab === 'account' ? 'Your own password and API tokens.'
    : current ? current.description : '';
  const helpTopic = current ? current.help : null;
  const paletteList = [...visibleGroups.flatMap((g) => g.items.map(([id, label, , description2]) =>
    ({ id, label, description: description2, group: g.label }))),
    { id: 'account', label: 'My account', description: 'Your own password and API tokens.', group: 'App' },
    ...(isAdmin ? [{ id: 'settings', label: 'Settings', description: 'The installation: licence, data, agreements and AI.', group: 'App' }] : [])];

  return html`<div class="app m-app">
    <header class="m-top">
      <a class="m-brand" href="#overview" title="EagleScope home">
        <img class="brand-logo brand-logo-light" src="/static/img/eaglescope.png" alt="" />
        <img class="brand-logo brand-logo-dark" src="/static/img/eaglescope-black.jpg" alt="" />
        <span class="m-brand-text"><span class="brand-title">EagleScope</span>
          <span class="brand-sub">Hunt Exposures at Eagle Speed</span></span>
      </a>
      ${projects.length > 0 && html`<select class="input m-project" value=${project} title="Project"
        aria-label="Project"
        onChange=${(e) => {
          if (e.target.value === '__manage') { go('runs'); return; }
          onProject(e.target.value);
        }}>
        ${projects.map((p) => html`<option value=${p.slug}>${p.name}</option>`)}
        <option value="__manage">+ New project / manage…</option>
      </select>`}
      <button class="m-search" type="button" onClick=${() => setPalette(true)}
        aria-label="Go to a page (Ctrl or Cmd K)">
        <${Icon} name="search" /><span>Go to a page</span><kbd>⌘K</kbd>
      </button>
      <span class="spacer"></span>
      <${SettingsLink} active=${tab === 'settings'} show=${isAdmin} />
      <${ThemeToggle} />
    </header>

    <div class="m-body">
      ${nav ? html`<aside class="m-side" aria-label="Sections">
        ${visibleGroups.map((group) => html`<div class="m-group" key=${group.id}>
          <div class="m-group-title">${group.label}</div>
          ${group.items.map(([id, label, icon]) => html`<button class=${locked(id) ? 'm-item is-locked' : 'm-item'}
            key=${id} type="button" aria-current=${tab === id ? 'page' : null}
            aria-disabled=${locked(id) ? 'true' : null}
            title=${locked(id) ? (!isPro() ? 'Part of EagleScope Pro.' : isAdmin ? 'Needs a licence. Open Settings → Licence.' : 'Needs a licence. Ask an administrator.') : null}
            onClick=${() => (locked(id) ? (isPro() && isAdmin ? go('settings') : null) : go(id))}>
            <${Icon} name=${icon} /><span>${label}</span>${locked(id) ? html`<span class="m-lock">${isPro() ? 'Licence' : 'Pro'}</span>` : null}
          </button>`)}
        </div>`)}
        <div class="m-side-foot">
          <button class="m-item" type="button" aria-current=${tab === 'account' ? 'page' : null}
            onClick=${() => go('account')}>
            <${Icon} name="check" /><span>My account</span>
          </button>
          ${isAdmin ? html`<button class="m-item" type="button" aria-current=${tab === 'settings' ? 'page' : null}
            onClick=${() => go('settings')}>
            <${Icon} name="gear" /><span>Settings</span>
          </button>` : null}
        </div>
      </aside>` : null}

      <main class="m-main">
        ${title ? html`<header class="m-page-head">
          <div class="m-page-titles">
            ${tab === 'settings' && onBack ? html`<button class="m-back-link" type="button"
              onClick=${onBack}>← Back</button>` : null}
            <h1 class="m-page-title">${title}</h1>
            ${description ? html`<p class="m-page-sub">${description}</p>` : null}
          </div>
          <div class="m-page-actions">
            ${helpTopic ? html`<${Help} topic=${helpTopic} />` : null}
          </div>
        </header>` : null}
        ${licence && licence.mode !== 'licensed' ? html`<div class="trial-banner" role="note">
          <div class="trial-banner-text">
            <strong>You are on the free trial.</strong>
            One apex domain and basic scans. Verify checks, QuickScan, AdvancedScan and scheduled scans
            unlock with a licence${isAdmin ? '.' : '. Ask an administrator to install one.'}
          </div>
          ${isAdmin ? html`<button class="btn btn-primary" type="button" onClick=${() => go('settings')}>See licence options</button>` : null}
        </div>` : null}
        <div class="m-page">${children}</div>
      </main>
    </div>

    ${palette ? html`<${CommandPalette} pages=${paletteList} onPick=${go}
      onClose=${() => setPalette(false)} />` : null}
  </div>`;
}
