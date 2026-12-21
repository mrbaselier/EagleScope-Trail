// Light and dark theme, shared by the access-key screen and the app shell.
//
// The choice lives on <body data-theme="..."> (tokens.css keys every colour off
// it) and is remembered per browser in localStorage. A visitor who has never
// picked one gets their operating system's preference, so a dark-mode desktop
// opens EagleScope dark without a click.
//
// Both screens render a ThemeToggle, and each one reads and writes the same
// body attribute, so the access-key screen can be switched before login.

import { h } from 'preact';
import { useState } from 'preact/hooks';
import htm from 'htm';

const html = htm.bind(h);

export const THEME_KEY = 'eaglescope-theme';

function storedTheme() {
  try {
    const value = window.localStorage.getItem(THEME_KEY);
    return value === 'light' || value === 'dark' ? value : '';
  } catch {
    return '';
  }
}

function systemTheme() {
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
    ? 'dark'
    : 'light';
}

export function currentTheme() {
  return document.body.dataset.theme === 'dark' ? 'dark' : 'light';
}

export function setTheme(theme) {
  document.body.dataset.theme = theme;
  try {
    window.localStorage.setItem(THEME_KEY, theme);
  } catch {
    // Storage disabled: the choice still applies for this page load.
  }
}

/** Call once, before the first render, so nothing flashes the wrong palette. */
export function applyInitialTheme() {
  document.body.dataset.theme = storedTheme() || systemTheme();
}

export function ThemeToggle() {
  const [theme, setLocal] = useState(currentTheme);
  const next = theme === 'dark' ? 'light' : 'dark';
  return html`<button class="btn btn-sm theme-toggle" type="button"
    aria-label=${`Switch to ${next} mode`}
    title=${`Switch to ${next} mode`}
    onClick=${() => {
      setTheme(next);
      setLocal(next);
    }}>
    ${theme === 'dark' ? '☀ Light' : '☾ Dark'}
  </button>`;
}
