/* VoiceDesk AI — embeddable public Website AI Voice Widget (1-line embed).
 *
 * Drop this onto any allowed customer site:
 *   <script src="https://your-host/widget.js" data-title="Talk to AI Receptionist"
 *           data-niche="dental" data-accent="#0d9488" async></script>
 *
 * It renders a floating "Talk to AI" button (bottom-right) in a closed
 * Shadow DOM so the host page's CSS can't break it, and opens an isolated
 * iframe (/widget-frame) that carries the microphone permission. All
 * security (origin allow-list, per-IP caps, Turnstile, the 90s hard cap)
 * is enforced server-side — this script only renders UI and relays events.
 *
 * This file is public and intentionally has no secrets. It reads its config
 * from the public GET /api/widget/config endpoint (caps + Turnstile site key
 * only; the site key is public by design).
 */
(() => {
  'use strict';

  // Capture the <script> element synchronously at top level: `document.currentScript`
  // is only defined while this body first runs. If the browser cleared it by the
  // time we execute, fall back to a DOM lookup so the widget still boots.
  const script =
    document.currentScript ||
    document.querySelector('script[src*="/widget.js"]');
  if (!script) return;

  // ---- Read embed attributes (all optional, safe defaults) ---------------
  const ATTR = (name) => (script.getAttribute(name) || '').trim();
  const cfg = {
    title: ATTR('data-title') || 'Talk to AI Receptionist',
    niche: ATTR('data-niche') || '',
    accent: ATTR('data-accent') || '#4f46e5',
    language: ATTR('data-language') || '',
    business: ATTR('data-business') || '',
  };

  // ---- Resolve the public origin of the VoiceDesk *server* ---------------
  // This embed runs on a customer site, so `location.origin` is the customer's
  // host, not ours. The iframe and API calls must point back at the deployment
  // that served this script. The server bakes that origin into the copy it
  // serves by replacing the quoted placeholder literal in the
  // constant below with a JSON-encoded string literal (from PUBLIC_BASE_URL,
  // else the request's Host / X-Forwarded-Proto headers). When substituted it holds a concrete https(s) origin, or ""
  // when nothing usable was found (e.g. a loopback Host we refuse to inject).
  // The marker WIDGET_ORIGIN_UNSET is built from two concatenated literals so
  // the server's single-token replace cannot clobber it — it detects a
  // verbatim (un-substituted) copy served in local dev. Either way we fall
  // back to the <script> tag's own URL and NEVER to a hardcoded
  // loopback/localhost host.
  const WIDGET_SERVER_ORIGIN = "__WIDGET_SERVER_ORIGIN__";
  const WIDGET_ORIGIN_UNSET = "__WIDGET_" + "SERVER_ORIGIN__";
  function resolveRoot() {
    const injected =
      WIDGET_SERVER_ORIGIN && WIDGET_SERVER_ORIGIN !== WIDGET_ORIGIN_UNSET
        ? WIDGET_SERVER_ORIGIN.replace(/\/+$/, "")
        : "";
    if (injected) return injected;
    // No usable server-injected origin: use the deployment host that served the
    // <script> this widget came from (its own URL origin).
    try {
      if (script.src) return new URL(script.src).origin;
      const alt = document.querySelector('script[src*="/widget.js"]');
      if (alt && alt.src) return new URL(alt.src).origin;
    } catch (_) {
      /* malformed URL — fall through to the page origin */
    }
    return location.origin;
  }

  const root = resolveRoot();
  const frameParams = new URLSearchParams();
  if (cfg.niche) frameParams.set('niche', cfg.niche);
  if (cfg.business) frameParams.set('business', cfg.business);
  if (cfg.language) frameParams.set('language', cfg.language);
  if (location.origin && location.origin !== 'null') {
    frameParams.set('parent_origin', location.origin);
  }
  const frameQuery = frameParams.toString();
  const frameSrc = root + '/widget-frame' + (frameQuery ? `?${frameQuery}` : '');

  // ---- Floating button in a Shadow DOM (isolates host-page CSS) ----------
  const host = document.createElement('div');
  host.setAttribute('aria-hidden', 'false');
  host.style.cssText = 'all:initial; position:fixed; z-index:2147483647;';
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = `
    :host{all:initial;}
    *{box-sizing:border-box;font-family:var(--font);font-size:14px;line-height:1.4;}
    :root{--font:system-ui,-apple-system,'Segoe UI',Roboto,'Noto Sans Devanagari',sans-serif;}
    .panel{position:fixed;bottom:24px;right:24px;z-index:2147483647;
      display:flex;flex-direction:column;align-items:flex-end;gap:12px;}
    .card{width:352px;max-width:calc(100vw - 48px);background:#fff;color:#0f172a;
      border:1px solid #e2e8f0;border-radius:18px;box-shadow:0 20px 50px -16px rgba(15,23,42,.28);
      overflow:hidden;transform-origin:bottom right;}
    .card.hidden{display:none;}
    .card iframe{display:block;width:100%;height:432px;border:0;background:#f8fafc;}
    /* The open card always sits ABOVE the mic button (flex column + 12px gap),
       so it never overlaps the fab. On short or narrow viewports we shrink the
       frame so the card stays fully on-screen instead of pushing off the top. */
    @media (max-height:640px){
      .card iframe{height:calc(100vh - 152px);}
    }
    @media (max-width:480px){
      .panel{left:16px;right:16px;bottom:16px;align-items:stretch;}
      .card{width:100%;max-width:none;}
      .card iframe{height:calc(100vh - 140px);}
      .fabwrap{align-self:flex-end;}
    }
    .fab{width:60px;height:60px;border-radius:50%;border:0;cursor:pointer;
      background:var(--accent,#4f46e5);color:#fff;display:grid;place-items:center;
      box-shadow:0 14px 30px -8px rgba(15,23,42,.4);transition:transform .15s ease;}
    .fab:hover{transform:scale(1.05);} .fab:active{transform:scale(.97);}
    .fab svg{width:26px;height:26px;}
    .lbl{position:absolute;bottom:20px;right:66px;background:#0f172a;color:#fff;
      font-size:12px;font-weight:600;padding:5px 10px;border-radius:8px;opacity:0;
      pointer-events:none;transition:opacity .15s ease;white-space:nowrap;}
    .fabwrap:hover .lbl{opacity:1;}
    .fabwrap{position:relative;}
    .close{position:absolute;top:8px;right:8px;z-index:2;width:26px;height:26px;border-radius:50%;
      border:0;background:rgba(15,23,42,.5);color:#fff;cursor:pointer;font-size:15px;line-height:1;}
  `;
  shadow.appendChild(style);

  const panel = document.createElement('div');
  panel.className = 'panel';

  const card = document.createElement('div');
  card.className = 'card hidden';

  const closeBtn = document.createElement('button');
  closeBtn.className = 'close';
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Close widget');
  closeBtn.textContent = '\u00d7';
  card.appendChild(closeBtn);

  const iframe = document.createElement('iframe');
  iframe.title = cfg.title;
  // Microphone + autoplay delegated-permission flags for the embedded voice
  // UI; the frame is origin-isolated by the server's strict CSP and only the
  // server-verified session may run. No restrictive attribute is set on the
  // iframe: the previous value mixed `allow-scripts` with
  // `allow-same-origin` (which voids any restriction) plus an invalid mic
  // token, and that combination is what made Chromium log the console
  // warning in the live embed.
  iframe.setAttribute('allow', 'microphone; autoplay');
  iframe.setAttribute('referrerpolicy', 'strict-origin-when-cross-origin');
  // Lazy-load the heavy frame only on first open (keeps the page fast).
  card.appendChild(iframe);
  panel.appendChild(card);

  const fabwrap = document.createElement('div');
  fabwrap.className = 'fabwrap';
  const lbl = document.createElement('span');
  lbl.className = 'lbl';
  lbl.textContent = cfg.title;
  const fab = document.createElement('button');
  fab.className = 'fab';
  fab.type = 'button';
  fab.setAttribute('aria-label', cfg.title);
  fab.innerHTML =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/>' +
    '<path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>';
  fabwrap.appendChild(lbl);
  fabwrap.appendChild(fab);
  panel.appendChild(fabwrap);
  shadow.appendChild(panel);

  (document.body || document.documentElement).appendChild(host);

  // ---- Open / close -------------------------------------------------------
  let opened = false;
  function open() {
    if (!iframe.src) {
      iframe.src = frameSrc; // first open: load the frame
    }
    card.classList.remove('hidden');
    opened = true;
  }
  function close() {
    card.classList.add('hidden');
  }
  fab.addEventListener('click', open);
  closeBtn.addEventListener('click', close);
  // PostMessage lets the frame ask the host to close on End / session_ended.
  window.addEventListener('message', (ev) => {
    if (ev.data && ev.data.type === 'voicedesk-close' && opened) close();
  });
})();
