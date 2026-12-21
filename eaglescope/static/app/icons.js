// Small shared pieces of drawing that several views use.

import { h } from 'preact';
import htm from 'htm';

const html = htm.bind(h);

/** The AI mark: two sparkles. Put it in front of any button that asks the AI to do something. */
export function AiIcon({ size = 14 }) {
  return html`<svg class="ai-icon" width=${size} height=${size} viewBox="0 0 24 24"
    aria-hidden="true" focusable="false">
    <path fill="currentColor" d="M9.5 3.5l1.7 5.3 5.3 1.7-5.3 1.7-1.7 5.3-1.7-5.3-5.3-1.7 5.3-1.7z"/>
    <path fill="currentColor" d="M18 2.5l.9 2.6 2.6.9-2.6.9-.9 2.6-.9-2.6-2.6-.9 2.6-.9z"/>
  </svg>`;
}
