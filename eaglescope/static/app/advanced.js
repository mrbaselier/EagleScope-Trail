// The AdvancedScan information page. It is shared by EagleScope Pro and Trail, so it has no licensed code in it and
// makes no network calls. AdvancedScan tokens are sold on the website, not in this application.
import { h } from 'preact';
import { useRef } from 'preact/hooks';
import htm from 'htm';

const html = htm.bind(h);

export const ADVANCED_WEBSITE = 'https://eaglescope.io';
export const ADVANCED_ORDER = 'https://eaglescope.io/ai-pentest';

const STEPS = [
  ['Choose the target', 'One website or web app that you own, or that you are authorised in writing to test.'],
  ['Confirm the scope', 'You confirm your authorisation when you order. The Authorized Security Testing Agreement applies to every test.'],
  ['The AI tests and checks', 'It explores the application, tries to confirm each issue it finds, and records the evidence.'],
  ['Receive the report', 'Each finding with its severity, the steps to reproduce it and how to fix it. Download it within 30 days.'],
];

const PATH = ['Target', 'Recon', 'Hypothesis', 'Confirmed', 'Fix'];

const WHAT_YOU_GET = [
  'It goes much further than QuickScan. QuickScan checks the surface with Nmap and OWASP ZAP; AdvancedScan tests the application itself, the way a penetration tester would.',
  'It tries to confirm each issue it finds, so you see what it could actually prove, with the evidence.',
  'Every finding is explained, with steps to reproduce it and how to fix it.',
  'Run it again after the fixes to see whether the security posture has improved.',
  'One domain per scan, and you choose which one.',
];

// A made-up finding that shows the shape of a report. Names and values are invented.
const SAMPLE = {
  title: 'Invoice export returns another customer\u2019s record',
  severity: 'High',
  found: 'The export endpoint accepts an invoice number that belongs to a different customer account and returns the full record.',
  evidence: 'GET /api/invoices/export?id=2041   (signed in as account 1187)\n200 OK   {"customer": "account 2290", "amount": "EUR 480.00", ...}',
  reproduce: [
    'Sign in to an account and note one of its invoice numbers.',
    'Change the id in the export request to an invoice that belongs to another account.',
    'The record of the other account is returned.',
  ],
  fix: 'Before returning an invoice, check on the server that it belongs to the signed-in account.',
};

function reducedMotion() {
  return typeof window !== 'undefined' && window.matchMedia
    && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function AttackPath() {
  const still = reducedMotion();
  const xs = PATH.map((_, i) => 60 + i * 140);
  const line = `M${xs[0]},70 L${xs[xs.length - 1]},70`;
  return html`<svg class="adv-path" viewBox="0 0 700 130" role="img"
      aria-label="AdvancedScan path: target, recon, hypothesis, confirmed finding, fix">
    <path d=${line} class="adv-path-line" />
    ${PATH.map((label, i) => html`
      <g class=${'adv-node' + (i === 3 ? ' adv-node-hit' : '')}>
        <circle cx=${xs[i]} cy="70" r="16" />
        <text x=${xs[i]} y="108" text-anchor="middle">${label}</text>
      </g>`)}
    ${still ? null : html`<circle r="5" class="adv-dot">
        <animateMotion dur="5.5s" repeatCount="indefinite" path=${line} />
      </circle>`}
  </svg>`;
}

export function AdvancedScanView() {
  const sample = useRef(null);
  const showSample = () => sample.current && sample.current.scrollIntoView({ behavior: 'smooth', block: 'start' });

  return html`<div class="view-scroll adv">
    <section class="adv-hero card">
      <div class="adv-eyebrow">AI penetration test</div>
      <h2 class="adv-title">AdvancedScan</h2>
      <p class="adv-lead">An AI-powered penetration test of one website or web app. It explores the target, tries to
        confirm each issue it finds, and records the evidence. It is far more thorough than a QuickScan.</p>
      <div class="adv-actions">
        <a class="btn btn-primary" href=${ADVANCED_ORDER} target="_blank" rel="noopener noreferrer">
          Order an AI pentest at eaglescope.io</a>
        <button type="button" class="btn adv-ghost" onClick=${showSample}>See a sample report</button>
      </div>
      <p class="adv-note">Tokens are sold on the website. This installation does not start or sell AdvancedScan scans.</p>
    </section>

    <section class="adv-card card">
      <h3>How a test runs</h3>
      <${AttackPath} />
      <ol class="adv-steps">
        ${STEPS.map(([title, text], i) => html`<li class="adv-step">
          <span class="adv-num">${i + 1}</span>
          <div><strong>${title}</strong><p>${text}</p></div>
        </li>`)}
      </ol>
    </section>

    <section class="adv-card card" ref=${sample}>
      <h3>Sample report</h3>
      <p class="adv-note">A made-up example of one finding, to show what you receive.</p>
      <article class="adv-finding">
        <header>
          <h4>${SAMPLE.title}</h4>
          <span class="adv-sev">${SAMPLE.severity}</span>
          <span class="adv-verified">Confirmed</span>
        </header>
        <p>${SAMPLE.found}</p>
        <div class="adv-label">Evidence</div>
        <pre class="adv-evidence">${SAMPLE.evidence}</pre>
        <div class="adv-label">Steps to reproduce</div>
        <ol>${SAMPLE.reproduce.map((s) => html`<li>${s}</li>`)}</ol>
        <div class="adv-label">How to fix it</div>
        <p>${SAMPLE.fix}</p>
      </article>
    </section>

    <section class="adv-card card">
      <h3>What you get</h3>
      <ul class="adv-list">
        ${WHAT_YOU_GET.map((b) => html`<li>${b}</li>`)}
      </ul>
      <div class="adv-actions">
        <a class="btn btn-primary" href=${ADVANCED_ORDER} target="_blank" rel="noopener noreferrer">
          Order at eaglescope.io</a>
      </div>
    </section>
  </div>`;
}
