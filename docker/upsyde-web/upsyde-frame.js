/**
 * Upsyde: the web vault inside the Upsyde super-app frame (UPSYDE.md, "Embedded in the super-app"; server side —
 * src/upsyde_embed.rs). Added to web-vault/index.html at image build (docker/Dockerfile.debian).
 *
 * Outside the frame this does nothing: connectUpsyde() resolves to null and the web vault is the normal site.
 * Inside it, when the web vault is on its sign-in page:
 *  1. take the person's token from the super-app (narrowed to the vaultwarden Zitadel project);
 *  2. POST it to /identity/upsyde/embed — the server checks it and sets a short, one-use HttpOnly cookie;
 *  3. open the web vault's own SSO page; /identity/connect/authorize sees the cookie and completes SSO without the
 *     Zitadel login page, which may not be framed.
 * The master password stays the web vault's business: it is typed here and never leaves this page.
 * The token is held in memory by upsyde-embed.js only; it is sent once to this origin and nowhere else.
 */
import { connectUpsyde, EmbedError } from './upsyde-embed.js';

const SHELL_ORIGINS = ['https://app.upsyde.org'];
/** Vaultwarden ignores the organisation identifier; the web vault needs one to start SSO by itself */
const SSO_PAGE = '#/sso?identifier=upsyde';
/**
 * Pages the web vault sends a person to when nobody is signed in on this device. Not the empty address: before Angular
 * picks a route the hash is empty also for a signed-in (or locked) person.
 */
const SIGNED_OUT = /^#\/(login|sso)(?:[?/]|$)/;
/** One page load signs in at most this often: a refused sign-in must not loop */
const MAX_TRIES = 2;

let tries = 0;
let busy = false;

function signedOut() {
  const hash = window.location.hash;
  // An identifier or a code in the address: SSO is already running (ours or the person's own)
  return SIGNED_OUT.test(hash) && !/[?&](identifier|code)=/.test(hash);
}

async function postToken(token) {
  return fetch('/identity/upsyde/embed', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', 'x-upsyde-embed': '1' },
    body: JSON.stringify({ token }),
  });
}

async function signIn(upsyde) {
  if (busy || tries >= MAX_TRIES || !signedOut()) return;
  busy = true;
  tries += 1;
  try {
    let res = await postToken(await upsyde.token());
    // A token the server refused: one fresh one from the super-app, as its contract asks
    if (res.status === 400 || res.status === 401) res = await postToken(await upsyde.refresh());
    if (!res.ok) {
      console.warn('Upsyde: frame sign-in refused', res.status);
      return;
    }
    window.location.hash = SSO_PAGE;
  } catch (e) {
    // 'sign-in': the super-app session is over — the super-app itself asks the person to sign in again
    if (!(e instanceof EmbedError)) console.warn('Upsyde: frame sign-in failed', e);
  } finally {
    busy = false;
  }
}

function pathToReport() {
  const hash = window.location.hash || '#/';
  // Never put SSO codes or states into the super-app's address
  if (/^#\/sso/.test(hash) || /[?&](code|state)=/.test(hash)) return null;
  return `/${hash}`;
}

connectUpsyde({ shellOrigins: SHELL_ORIGINS, can: ['navigate'] }).then((upsyde) => {
  if (!upsyde) return;
  document.documentElement.dataset.upsydeFrame = '';
  const onChange = () => {
    void signIn(upsyde);
    const path = pathToReport();
    if (path) upsyde.reportPath(path);
  };
  upsyde.onNavigate((path) => {
    const at = path.indexOf('#');
    if (at !== -1) window.location.hash = path.slice(at);
  });
  window.addEventListener('hashchange', onChange);
  onChange();
});
