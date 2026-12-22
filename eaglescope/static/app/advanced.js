// The AdvancedScan information page. It is shared by EagleScope Pro and Trail, so it has no
// licensed code in it. AdvancedScan tokens are sold on the website, not in this application.
import { h } from 'preact';
import htm from 'htm';

const html = htm.bind(h);

export const ADVANCED_WEBSITE = 'https://eaglescope.io';

const BENEFITS = [
  'It goes much further than QuickScan. QuickScan checks the surface with Nmap and OWASP ZAP; AdvancedScan tests the application itself, the way a penetration tester would.',
  'It tries to confirm each issue it finds, so you see what it could actually prove, with the evidence.',
  'Every finding is explained, with steps to reproduce it and how to fix it.',
  'You get a report in JSON and PDF, ready for your records or your customer.',
  'Run it again after the fixes to see whether the security posture has improved.',
  'One domain per scan, and you choose which one.',
];

export function AdvancedScanView() {
  return html`<div class="view-scroll">
    <div class="card" style="max-width:820px">
      <h3 style="margin-top:0">AdvancedScan</h3>
      <p style="font-size:15px;margin:0 0 var(--space-3)">
        AdvancedScan is an AI-powered penetration test of one website or web app. It explores the target,
        tries to confirm each issue it finds, and records the evidence. It is far more thorough than a
        QuickScan and gives a realistic picture of your security posture.
      </p>

      <h4 style="margin:var(--space-3) 0 var(--space-2)">What you get</h4>
      <ul style="margin:0 0 var(--space-3);padding-left:20px;line-height:1.6">
        ${BENEFITS.map((b) => html`<li>${b}</li>`)}
      </ul>

      <div style="display:flex;align-items:center;gap:var(--space-3);flex-wrap:wrap">
        <a class="btn btn-primary" href=${ADVANCED_WEBSITE} target="_blank" rel="noopener noreferrer">
          Buy AdvancedScan tokens at eaglescope.io</a>
      </div>
      <p class="subtle" style="margin:var(--space-3) 0 0">
        Tokens are sold on the website. This page only explains the feature; this installation does not
        sell or start AdvancedScan scans.
      </p>
    </div>
  </div>`;
}
