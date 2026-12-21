// Which build is running. Shared code reads this and never imports ./pro/ directly, so the same
// shared files work in EagleScope Pro and in EagleScope Trail. Trail is built without ./pro/.
//
// loadEdition() runs once before the first render. A Pro build then loads the Pro modules; a Trail
// build never asks for them. Components reach a Pro piece as edition.pro?.Name and show a note when
// it is missing.

export const edition = { name: 'trail', banner: null, pro: null };

export const isPro = () => edition.name === 'pro';

export async function loadEdition() {
  let info = { edition: 'trail', banner: null };
  try {
    const res = await fetch('/api/edition', { credentials: 'same-origin' });
    if (res.ok) info = await res.json();
  } catch (e) {
    // Offline or the server is down: keep the Trail limits, which are the stricter set.
  }
  edition.name = info.edition === 'pro' ? 'pro' : 'trail';
  edition.banner = info.banner || null;
  if (edition.name === 'pro') {
    edition.pro = await import('./pro/index.js');
  }
  return edition;
}
