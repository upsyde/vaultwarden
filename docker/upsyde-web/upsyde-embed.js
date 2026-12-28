/**
 * Upsyde embedded app client, protocol version 1.
 *
 * One file without dependencies. A service that the Upsyde app shows in a frame copies this file and
 * `upsyde-embed.d.ts` into its own code. It talks to the Upsyde page around the frame with `postMessage` and gives the
 * service the person's Zitadel access token, narrowed to the service's own project. The service sends that token to its
 * own API as `Authorization: Bearer`.
 *
 * Source: github.com/upsyde/super-app, `apps/upsyde/embed-client`. The contract: `docs/EMBEDDED-APPS.md` there.
 * The file is written in English because it lives in other repositories.
 *
 * Rules the service keeps:
 * - the token stays in memory: never in the URL, `localStorage`, `sessionStorage` or a cookie;
 * - no sign-in of its own inside the frame: on `EmbedError('sign-in')` tell the person to sign in again in Upsyde;
 * - no navigation of the top window.
 */

const MARK = 'embed';
const VERSION = 1;
const PATH_MAX = 500;
const TITLE_MAX = 200;
/** How long to wait for the shell's first answer before deciding the page is not inside Upsyde */
const INIT_WAIT_MS = 3000;
/** How long to wait for a token: the shell may have to ask Zitadel */
const TOKEN_WAIT_MS = 15000;
/** Ask for a new token once this share of its lifetime has passed */
const REFRESH_AT = 0.8;

const ERRORS = ['sign-in', 'unavailable', 'no-access'];
const CAN = ['navigate', 'back'];

/** Why there is no token. `code`: 'sign-in' | 'unavailable' | 'no-access' */
export class EmbedError extends Error {
  constructor(code) {
    super(`Upsyde embed: ${code}`);
    this.name = 'EmbedError';
    this.code = code;
  }
}

/** A path inside the service: starts with one `/`, no backslash or control characters, within the length limit */
function validPath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > PATH_MAX) return false;
  // eslint-disable-next-line no-control-regex
  if (path[0] !== '/' || /[\u0000-\u001f\u007f\\]/.test(path)) return false;
  const end = path.search(/[?#]/);
  const pathname = end === -1 ? path : path.slice(0, end);
  return !pathname.includes('//') && !pathname.split('/').some((s) => s === '.' || s === '..');
}

/**
 * Origins to send `ready` to. Where the browser tells the parent's origin (`location.ancestorOrigins`: Chrome, Safari),
 * it is that origin or nothing. Elsewhere (Firefox) every allowed origin is tried: the browser delivers a message only
 * to the origin it names, so a parent that is not on the list never sees it.
 */
function shellCandidates(win, shellOrigins) {
  const ancestors = win.location && win.location.ancestorOrigins;
  if (ancestors && ancestors.length > 0) return shellOrigins.includes(ancestors[0]) ? [ancestors[0]] : [];
  return shellOrigins;
}

/**
 * Connect to the Upsyde page around this frame.
 *
 * Resolves to `null` when the page is not inside Upsyde: it is not framed, the parent is not one of `shellOrigins`, or
 * the parent did not answer in `initWaitMs`. Then the service works as a normal site with its own sign-in.
 *
 * @param {object} options
 * @param {string[]} options.shellOrigins Origins of the Upsyde app allowed to hold this page: `['https://app.upsyde.org']`,
 *   plus local addresses in development.
 * @param {('navigate'|'back')[]} [options.can] What the service handles: `'navigate'` – `onNavigate` opens a path
 *   without a reload; `'back'` – `onBack` steps back inside the service.
 * @param {number} [options.initWaitMs]
 * @param {number} [options.tokenWaitMs]
 * @param {Window} [options.window] For tests.
 */
export function connectUpsyde(options) {
  const { shellOrigins, can = [], initWaitMs = INIT_WAIT_MS, tokenWaitMs = TOKEN_WAIT_MS } = options || {};
  if (!Array.isArray(shellOrigins) || shellOrigins.length === 0 || shellOrigins.some((o) => typeof o !== 'string' || o === '*'))
    throw new TypeError('connectUpsyde: shellOrigins must list the exact origins of the Upsyde app');
  const win = (options && options.window) || (typeof window === 'undefined' ? undefined : window);
  if (!win || !win.parent || win.parent === win) return Promise.resolve(null);
  const parent = win.parent;
  const candidates = shellCandidates(win, shellOrigins);
  if (candidates.length === 0) return Promise.resolve(null);

  /** The shell's origin: known from its first answer, and nothing else is listened to after that */
  let shell = null;
  let context = { lang: 'uk', theme: 'light', path: '/' };
  /** The current token: its value and, on this page's clock, when to ask for a new one and when it stops working */
  let token = null;
  let signedOut = false;
  let closed = false;
  let inflight = null;
  let seq = 0;
  let lastReported = null;
  /** A path the shell asked to open before the service registered `onNavigate` */
  let pendingPath = null;
  const waiting = new Map();
  const handlers = { navigate: null, back: null, context: null, signout: null };

  /** This window's address as a path, or '/' when it does not fit the rule */
  const here = () => {
    const l = win.location || {};
    const p = `${l.pathname || '/'}${l.search || ''}${l.hash || ''}`;
    return validPath(p) ? p : '/';
  };

  const post = (message) => {
    if (closed || !shell) return;
    parent.postMessage({ upsyde: MARK, v: VERSION, ...message }, shell);
  };

  const keep = (value, expiresIn) => {
    const now = Date.now();
    token = { value, refreshAt: now + expiresIn * 1000 * REFRESH_AT, expiresAt: now + expiresIn * 1000 };
  };

  const goodToken = (m) => typeof m.token === 'string' && m.token !== '' && typeof m.expiresIn === 'number' && m.expiresIn > 0;

  const request = () => {
    if (inflight) return inflight;
    seq += 1;
    const id = `${Date.now().toString(36)}-${seq}`;
    inflight = new Promise((resolve, reject) => {
      const timer = win.setTimeout(() => {
        waiting.delete(id);
        reject(new EmbedError('unavailable'));
      }, tokenWaitMs);
      waiting.set(id, { resolve, reject, timer });
      post({ type: 'token', id });
    }).finally(() => {
      inflight = null;
    });
    return inflight;
  };

  const failWaiting = (code) => {
    for (const [id, w] of waiting) {
      win.clearTimeout(w.timer);
      waiting.delete(id);
      w.reject(new EmbedError(code));
    }
  };

  const subscribe = (name, fn) => {
    if (typeof fn !== 'function') throw new TypeError(`upsyde.${name}: a function is expected`);
    handlers[name] = fn;
    return () => {
      if (handlers[name] === fn) handlers[name] = null;
    };
  };

  const api = {
    /** The origin of the Upsyde app this page talks to */
    get shellOrigin() {
      return shell;
    },
    /** The person's language in Upsyde: 'uk' | 'en' */
    get lang() {
      return context.lang;
    },
    /** The theme the person sees in Upsyde: 'light' | 'dark' */
    get theme() {
      return context.theme;
    },
    /** The path Upsyde opened this page with; this window's own address when the page reloaded inside the frame by itself */
    get path() {
      return context.path;
    },
    /**
     * The token for the service's API. Returns the one in memory while it is fresh and asks the shell for a new one
     * ahead of its end. Rejects with `EmbedError`.
     */
    async token() {
      if (closed || signedOut) throw new EmbedError('sign-in');
      if (token && Date.now() < token.refreshAt) return token.value;
      try {
        return await request();
      } catch (e) {
        // The shell could not get a new token right now, and the old one still works
        if (e instanceof EmbedError && e.code === 'unavailable' && token && Date.now() < token.expiresAt) return token.value;
        throw e;
      }
    },
    /** A new token after the service's API answered 401. The shell may give the same one for up to 5 minutes */
    refresh() {
      if (closed || signedOut) return Promise.reject(new EmbedError('sign-in'));
      token = null;
      return request();
    },
    /**
     * Tell Upsyde that the page inside the frame changed. Upsyde writes the path into its own address, so a reload and
     * a shared link open the same page. Without arguments – the current address of this window.
     * Returns false when the path breaks the rules and was not sent.
     */
    reportPath(path, title) {
      const p = path === undefined ? `${win.location.pathname}${win.location.search}${win.location.hash}` : path;
      if (!validPath(p)) return false;
      const t = typeof title === 'string' && title !== '' ? title.slice(0, TITLE_MAX) : undefined;
      const key = `${p}\n${t === undefined ? '' : t}`;
      if (key === lastReported) return true;
      lastReported = key;
      post(t === undefined ? { type: 'path', path: p } : { type: 'path', path: p, title: t });
      return true;
    },
    /** Upsyde asks to open a path (a notification link). Needs `can: ['navigate']` */
    onNavigate(fn) {
      const off = subscribe('navigate', fn);
      if (pendingPath !== null) {
        const p = pendingPath;
        pendingPath = null;
        fn(p);
      }
      return off;
    },
    /**
     * Upsyde asks for one step back inside the service. Return true when the step was made, false when there is
     * nowhere to go: then Upsyde steps back itself. Needs `can: ['back']`
     */
    onBack(fn) {
      return subscribe('back', fn);
    },
    /** The person changed the language or the theme in Upsyde */
    onContext(fn) {
      return subscribe('context', fn);
    },
    /** The person's Upsyde session ended: drop everything of theirs from memory */
    onSignOut(fn) {
      return subscribe('signout', fn);
    },
    /** Stop listening. For tests and for a page that leaves embedded mode */
    close() {
      if (closed) return;
      closed = true;
      token = null;
      win.removeEventListener('message', onMessage);
      failWaiting('unavailable');
    },
  };

  let settle = null;

  function onMessage(event) {
    if (closed || event.source !== parent) return;
    if (shell ? event.origin !== shell : !candidates.includes(event.origin)) return;
    const m = event.data;
    if (!m || typeof m !== 'object' || m.upsyde !== MARK || m.v !== VERSION) return;
    switch (m.type) {
      case 'init': {
        shell = event.origin;
        context = {
          lang: m.lang === 'en' ? 'en' : 'uk',
          theme: m.theme === 'dark' ? 'dark' : 'light',
          // The shell names a path only when it has just loaded the frame. A page that reloaded inside the frame by
          // itself is already where it should be.
          path: validPath(m.path) ? m.path : here(),
        };
        if (goodToken(m)) keep(m.token, m.expiresIn);
        if (settle) settle(api);
        return;
      }
      case 'token': {
        const w = waiting.get(m.id);
        if (!w) return;
        waiting.delete(m.id);
        win.clearTimeout(w.timer);
        if (goodToken(m)) {
          keep(m.token, m.expiresIn);
          w.resolve(m.token);
        } else {
          w.reject(new EmbedError(ERRORS.includes(m.error) ? m.error : 'unavailable'));
        }
        return;
      }
      case 'navigate': {
        if (!validPath(m.path)) return;
        // Whatever the service does with it, its next report is news to the shell
        lastReported = null;
        if (handlers.navigate) handlers.navigate(m.path);
        else pendingPath = m.path;
        return;
      }
      case 'back': {
        const done = (handled) => post({ type: 'back-done', handled: handled === true });
        try {
          Promise.resolve(handlers.back ? handlers.back() : false).then(done, () => done(false));
        } catch {
          done(false);
        }
        return;
      }
      case 'context': {
        context = {
          ...context,
          lang: m.lang === 'en' ? 'en' : m.lang === 'uk' ? 'uk' : context.lang,
          theme: m.theme === 'dark' ? 'dark' : m.theme === 'light' ? 'light' : context.theme,
        };
        if (handlers.context) handlers.context({ lang: context.lang, theme: context.theme });
        return;
      }
      case 'signout': {
        signedOut = true;
        token = null;
        failWaiting('sign-in');
        if (handlers.signout) handlers.signout();
        return;
      }
      default:
    }
  }

  return new Promise((resolve) => {
    const timer = win.setTimeout(() => {
      settle = null;
      closed = true;
      win.removeEventListener('message', onMessage);
      resolve(null);
    }, initWaitMs);
    settle = (value) => {
      settle = null;
      win.clearTimeout(timer);
      resolve(value);
    };
    win.addEventListener('message', onMessage);
    const ready = { upsyde: MARK, v: VERSION, type: 'ready', can: CAN.filter((c) => can.includes(c)) };
    for (const origin of candidates) parent.postMessage(ready, origin);
  });
}
