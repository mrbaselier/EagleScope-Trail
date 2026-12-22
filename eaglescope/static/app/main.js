// App shell: hash routing, run and project pickers, theme toggle.

import { h, render } from 'preact';
import { useCallback, useEffect, useState } from 'preact/hooks';
import htm from 'htm';
import { store } from './store.js';
import { AuthGate } from './auth.js';
import { readHash, writeHash } from './lib.js';
import { CoverageView, GalleryView, OverviewView, RunsView } from './views.js';
import { FindingsView, MethodologyView } from './risk.js';
import { ExecView } from './exec.js';
import { AdvancedScanView } from './advanced.js';
import { ChangesView } from './history.js';
import { TechnologyView } from './inventory.js';
import { SetupView } from './manage.js';
import { AccountSection } from './account.js';
import { DiscoveredView } from './discovered.js';
import { edition, loadEdition } from './edition.js';
import { Boundary } from './boundary.js';
import { SettingsView } from './settings.js';
import { applyInitialTheme } from './theme.js';
import { ModernShell } from './modern.js';
import { DisclaimerGate } from './disclaimer.js';
import { DocsView } from './docs.js';

const html = htm.bind(h);

// Set before anything renders, so the access-key screen (auth.js) and the app
// both start on the right palette. The stored choice wins; otherwise the OS.
applyInitialTheme();
// The layout class is set before the first render too: the modern CSS keys off it.
document.body.classList.add('layout-modern');

// Five plain-language sections instead of fourteen equal tabs.
//
// The old bar asked the reader to understand the whole tool before clicking
// anything, and an executive has no way to tell "Infra" from "Coverage" from
// "Method". These names are questions somebody actually arrives with.
//
// `simple: true` marks the sections a non-technical reader needs. The rest stay
// one click away rather than being removed — depth is the point of the tool.
const SECTIONS = [
  {
    id: 'summary', label: 'Summary', simple: true,
    help: 'section.summary',
    tabs: [['exec', 'Overview'], ['technology', 'Software']],
  },
  {
    id: 'fix', label: 'What to fix', simple: true,
    help: 'section.fix',
    tabs: [['findings', 'All issues'], ['gallery', 'Screenshots']],
  },
  {
    id: 'changed', label: 'What changed', simple: true,
    help: 'section.changed',
    tabs: [['changes', 'Since last scan'], ['discovered', 'Newly discovered']],
  },
  {
    id: 'data', label: 'Configuration',
    help: 'section.data',
    tabs: [['runs', 'Scans & projects'], ['coverage', 'What was collected'],
           ['methodology', 'How scoring works']],
  },
  {
    id: 'schedules', label: 'Schedules',
    help: 'section.schedules',
    tabs: [['schedule-summary', 'All schedules']],
  },
  {
    id: 'verify', label: 'Verify',
    help: 'section.verify',
    tabs: [['verify-run', 'Run checks'], ['verify-history', 'History'],
           ['verify-agreements', 'Agreements'], ['verify-templates', 'Templates']],
  },
];

// A section's own id (#fix, #data, #verify...) opens that section's first tab. Before this,
// a typed or bookmarked #fix showed Overview while the sidebar highlighted What to fix.
const SECTION_START = Object.fromEntries(SECTIONS.map((s) => [s.id, s.tabs[0][0]]));
function resolveTab(tab) {
  return SECTION_START[tab] || tab;
}

// A Pro page reached by its address in a Trail build. The menu greys these out; this covers a typed link.
function ProOnly({ label }) {
  return html`<div class="view-scroll"><div class="banner info" style="max-width:760px">
    ${label} is part of EagleScope Pro. Docs lists what EagleScope Trail includes.</div></div>`;
}

function AppBody() {
  const initial = readHash();
  const [tab, setTab] = useState(resolveTab(initial.tab));
  const [state, setState] = useState(initial.state);
  const [catalog, setCatalog] = useState(null);
  const [runs, setRuns] = useState(null);
  const [projects, setProjects] = useState([]);
  const [project, setProject] = useState('');
  const run = 'latest';
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    const onHash = () => {
      const next = readHash();
      setTab(resolveTab(next.tab));
      setState(next.state);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    store.projects().then((list) => {
      setProjects(list);
      // Also re-point when the selected project has just been deleted, or the
      // app keeps querying a slug the server no longer knows.
      const stillThere = list.some((p) => p.slug === project);
      if (!stillThere) setProject(list.length ? list[0].slug : '');
    }).catch(() => setProjects([]));
  }, [reloadKey]);

  useEffect(() => {
    store.runs(project || undefined).then(setRuns).catch(() => setRuns([]));
  }, [project, reloadKey]);

  useEffect(() => {
    store.columns(run, project || undefined)
      .then(setCatalog)
      .catch(() => setCatalog({ columns: [], groups: {}, default_visible: [] }));
  }, [run, project, reloadKey]);

  useEffect(() => { writeHash(tab, state); }, [tab, state]);

  const navigate = useCallback((nextTab, nextState) => {
    setTab(nextTab);
    if (nextState) setState((prev) => ({ ...prev, ...nextState, page: 1 }));
  }, []);

  // `/` focuses the omnibox, which is the fastest way into the grid.
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === '/' && !/^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName)) {
        e.preventDefault();
        const box = document.querySelector('.omnibox');
        if (box) box.focus();
        else navigate('exec');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [navigate]);

  if (!catalog) return html`<div class="loading">Loading…</div>`;

  const hasRuns = runs && runs.length > 0;

  const reload = () => setReloadKey((n) => n + 1);
  // Settings sits outside the sections, so no section is highlighted for it.

  // Nothing ingested anywhere: the only useful screen is the one that gets a
  // scan in. Showing fourteen empty tabs instead is how a tool feels broken on
  // first contact.
  //
  // With no projects at all the gate ignores the current tab, because deleting
  // the last project leaves you sitting on Runs with fourteen tabs that have
  // nothing behind them.
  const anyRuns = projects.some((p) => p.run_count > 0);
  if (tab === 'settings') {
    // Back returns to the page the user came from; with no earlier page it opens the Overview.
    const goBack = () => {
      if (window.history.length > 1) window.history.back();
      else navigate('overview');
    };
    return html`<${ModernShell} tab="settings" projects=${projects} project=${project}
      onProject=${setProject} onNavigate=${navigate} onBack=${goBack}>
      <${SettingsView} inPageHeader=${true} /><//>`;
  }
  if (!projects.length || (!anyRuns && tab !== 'runs')) {
    const setup = html`<${SetupView} projects=${projects} project=${project}
        onSelect=${setProject}
        onCreated=${(made) => { reload(); setProject(made.slug); }}
        onDeleted=${reload}
        onIngested=${() => { reload(); setTab('exec'); }} />`;
    return html`<${ModernShell} tab="setup" nav=${false} projects=${projects} project=${project}
      onProject=${setProject} onNavigate=${navigate}>${setup}<//>`;
  }

  if (tab === 'security-advanced') {
    return html`<${ModernShell} tab=${tab} projects=${projects} project=${project}
      onProject=${setProject} onNavigate=${navigate}>
      <${Boundary} resetKey=${tab} label="This page"><${AdvancedScanView} /><//>
    <//>`;
  }
  if (tab === 'security-quick' || tab === 'security-reports') {
    const P = edition.pro;
    const page = !P ? html`<${ProOnly} label="Security Scan" />`
      : tab === 'security-quick' ? html`<${P.QuickScanView} project=${project} />`
      : html`<${P.ReportsView} project=${project} />`;
    return html`<${ModernShell} tab=${tab} projects=${projects} project=${project}
      onProject=${setProject} onNavigate=${navigate}>
      <${Boundary} resetKey=${`${tab}|${project}`} label="This page">${page}<//>
    <//>`;
  }

  let body;
  if (tab === 'settings') {
    body = html`<${SettingsView} />`;
  } else if (tab === 'account') {
    body = html`<div class="view-scroll"><${AccountSection} /></div>`;
  } else if (!hasRuns && tab !== 'runs' && tab !== 'schedule-summary' && tab !== 'account'
      && tab !== 'verify-agreements' && tab !== 'verify-templates' && tab !== 'docs') {
    body = html`<div class="view-scroll"><div class="empty">
      <h2>Nothing in this project yet</h2>
      <p class="muted">Other projects have scans, but
        <strong>${project}</strong> does not.</p>
      <button class="btn btn-primary" onClick=${() => navigate('runs')}>
        Add a scan</button>
    </div></div>`;
  } else if (tab === 'exec') {
    body = html`<${ExecView} run=${run} project=${project} catalog=${catalog}
      state=${state} onNavigate=${navigate} />`;
  } else if (tab === 'changes') {
    body = html`<${ChangesView} run=${run} project=${project}
      onNavigate=${navigate} />`;
  } else if (tab === 'discovered') {
    body = html`<${DiscoveredView} run=${run} project=${project}
      onNavigate=${navigate} />`;
  } else if (tab === 'findings') {
    body = html`<${FindingsView} project=${project} onNavigate=${navigate} />`;
  } else if (tab === 'gallery') {
    body = html`<${GalleryView} run=${run} project=${project} />`;
  } else if (tab === 'methodology') {
    body = html`<${MethodologyView} run=${run} project=${project} />`;
  } else if (tab === 'technology') {
    body = html`<${TechnologyView} run=${run} project=${project}
      onNavigate=${navigate} />`;
  } else if (tab === 'coverage') {
    body = html`<${CoverageView} run=${run} project=${project} />`;
  } else if (tab === 'runs') {
    body = html`<${RunsView} projects=${projects} project=${project}
      onSelect=${setProject} onProjectsChanged=${reload}
      onIngested=${reload} />`;
  } else if (tab.startsWith('verify-')) {
    body = edition.pro
      ? html`<${edition.pro.VerifyView} tab=${tab} project=${project} />`
      : html`<${ProOnly} label="Specific Testing (Nuclei)" />`;
  } else if (tab === 'schedule-summary') {
    body = edition.pro ? html`<${edition.pro.ScheduleSummaryView} />` : html`<${ProOnly} label="Schedules" />`;
  } else if (tab === 'overview') {
    body = html`<${OverviewView} run=${run} project=${project} onNavigate=${navigate} />`;
  } else if (tab === 'docs') {
    body = html`<${DocsView} />`;
  } else if (tab === 'easm-reports') {
    body = edition.pro
      ? html`<div class="view-scroll"><${edition.pro.EasmReportsView} project=${project} /></div>`
      : html`<${ProOnly} label="EASM Reports" />`;
  } else {
    body = html`<${ExecView} run=${run} project=${project} catalog=${catalog}
      state=${state} onNavigate=${navigate} />`;
  }

  return html`<${ModernShell} tab=${tab} projects=${projects} project=${project}
    onProject=${setProject} onNavigate=${navigate}>
    <${Boundary} resetKey=${`${tab}|${project}`} label="This page">${body}<//>
  <//>`;
}

// The disclaimer covers the whole application once someone is signed in.
function App() {
  return html`<${DisclaimerGate}>
    ${edition.banner ? html`<div class="trail-banner" role="note">${edition.banner}</div>` : null}
    <${AppBody} /><//>`;
}

// The edition is read before the first render, so every page knows whether Pro is loaded.
loadEdition().then(() => {
  render(html`<${AuthGate}><${App} /></${AuthGate}>`, document.getElementById('root'));
});
