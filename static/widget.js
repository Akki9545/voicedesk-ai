/* VoiceDesk AI — embeddable public Website AI Voice Widget (1-line embed).
 *
 * Drop this onto any allowed customer site:
 *   <script src="https://your-host/widget.js" data-title="Talk to AI Receptionist"
 *           data-niche="dental" data-accent="#0d9488" async></script>
 *
 * It renders a floating "Talk to AI" button (bottom-right) in a closed
 * Shadow DOM so the host page's CSS can't break it, and opens an isolated
 * iframe (/widget-frame) that carries the microphone permission. All
 * security (origin allow-list, per-IP caps, Turnstile, hard server-side cap)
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

  // ---- Optional server-injected client config (?client=<slug>) ------------
  const WIDGET_CLIENT_CONFIG = "__WIDGET_CLIENT_CONFIG__";
  const CLIENT =
    WIDGET_CLIENT_CONFIG && typeof WIDGET_CLIENT_CONFIG === 'object'
      ? WIDGET_CLIENT_CONFIG
      : null;

  // ---- Read embed attributes (all optional, safe defaults) ---------------
  const ATTR = (name) => (script.getAttribute(name) || '').trim();
  const cfg = {
    title:
      ATTR('data-title') ||
      (CLIENT && CLIENT.business_name
        ? 'Talk to ' + CLIENT.business_name
        : 'Talk to AI Receptionist'),
    niche: ATTR('data-niche') || (CLIENT && CLIENT.niche) || '',
    accent:
      ATTR('data-accent') ||
      (CLIENT && CLIENT.brand_color) ||
      '#4f46e5',
    language:
      ATTR('data-language') ||
      (CLIENT && CLIENT.default_language) ||
      '',
    business:
      ATTR('data-business') ||
      (CLIENT && CLIENT.business_name) ||
      '',
    mode: (CLIENT && CLIENT.mode) || 'both',
    max_seconds: CLIENT && CLIENT.max_seconds ? CLIENT.max_seconds : null,
    client: (CLIENT && CLIENT.slug) || '',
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
  if (cfg.client) {
    frameParams.set('client', cfg.client);
  } else {
    if (cfg.niche) frameParams.set('niche', cfg.niche);
    if (cfg.business) frameParams.set('business', cfg.business);
    if (cfg.language) frameParams.set('language', cfg.language);
  }
  if (location.origin && location.origin !== 'null') {
    frameParams.set('parent_origin', location.origin);
  }
  const frameQuery = frameParams.toString();
  const frameSrc = root + '/widget-frame' + (frameQuery ? `?${frameQuery}` : '');
  const widgetOrigin = (() => {
    try {
      return new URL(frameSrc).origin;
    } catch (_) {
      return root;
    }
  })();

  // ---- Floating AI Voice Orb in a Shadow DOM (isolates host-page CSS) ----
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
      display:flex;flex-direction:column;align-items:flex-end;gap:12px;--accent:#4f46e5;}
    .card{width:352px;max-width:calc(100vw - 48px);max-height:calc(100vh - 110px);
      max-height:calc(100dvh - 110px);display:flex;flex-direction:column;
      background:#fff;color:#0f172a;border:1px solid #e2e8f0;border-radius:18px;
      box-shadow:0 20px 50px -16px rgba(15,23,42,.28);overflow:hidden;
      transform-origin:bottom right;position:relative;}
    .card.hidden{display:none;}
    .card iframe{display:block;width:100%;height:432px;max-height:calc(100vh - 112px);
      max-height:calc(100dvh - 112px);flex:1 1 auto;min-height:0;border:0;background:#f8fafc;}
    .card.has-frame-close .close{display:none;}
    /* Desktop (>640px) keeps the card anchored above the launcher with a
       dynamic-viewport max-height so it never clips on short laptop screens.
       Mobile (<=640px) renders a full viewport-safe sheet and hides the bottom
       launcher while open so host bottom docks/offset scripts cannot push the
       popup off the top of the screen. */
    @media (max-width:640px){
      :host(.vd-open){position:fixed !important;inset:0 !important;width:100% !important;
        height:100% !important;height:100dvh !important;transform:none !important;
        filter:none !important;perspective:none !important;contain:none !important;
        margin:0 !important;padding:0 !important;z-index:2147483647 !important;
        pointer-events:none !important;}
      .panel{right:16px;bottom:max(16px,env(safe-area-inset-bottom));}
      .panel.is-open{position:fixed !important;inset:0 !important;width:auto !important;
        height:auto !important;transform:none !important;margin:0 !important;padding:0 !important;
        pointer-events:none;z-index:2147483647 !important;}
      .panel.is-open .card:not(.hidden){
        position:fixed !important;
        left:8px !important;
        right:8px !important;
        top:max(8px,env(safe-area-inset-top)) !important;
        bottom:max(8px,env(safe-area-inset-bottom)) !important;
        width:auto !important;
        height:auto !important;
        max-width:none !important;
        max-height:calc(100vh - 16px) !important;
        max-height:calc(100dvh - 16px) !important;
        margin:0 !important;
        transform:none !important;
        display:flex !important;
        flex-direction:column !important;
        pointer-events:auto;
        z-index:2147483647 !important;
        border-radius:18px !important;
      }
      .panel.is-open .card iframe{width:100% !important;height:100% !important;
        max-height:none !important;flex:1 1 auto !important;min-height:0 !important;}
      .panel.is-open .fabwrap{display:none !important;}
      .fabwrap{align-self:flex-end;}
    }
    .fabwrap{position:relative;width:64px;height:64px;display:grid;place-items:center;}
    .orb-ring{position:absolute;inset:-4px;border-radius:50%;pointer-events:none;
      border:2px solid var(--accent,#4f46e5);opacity:0;transform:scale(.82);}
    .orb-ring.r1{animation:vdOrbPulse 2.8s cubic-bezier(.22,1,.36,1) infinite;}
    .orb-ring.r2{animation:vdOrbPulse 2.8s cubic-bezier(.22,1,.36,1) 1.4s infinite;}
    .panel.is-open .orb-ring{animation-duration:2.1s;border-color:rgba(99,102,241,.65);}
    @keyframes vdOrbPulse{
      0%{opacity:.52;transform:scale(.86);}
      70%{opacity:.08;transform:scale(1.24);}
      100%{opacity:0;transform:scale(1.3);}
    }
    .fab{position:relative;z-index:2;width:60px;height:60px;border-radius:50%;border:0;
      padding:0;cursor:pointer;color:#fff;display:grid;place-items:center;overflow:hidden;
      background:
        radial-gradient(circle at 28% 24%, rgba(255,255,255,.45) 0%, rgba(255,255,255,0) 42%),
        radial-gradient(circle at 75% 80%, rgba(6,182,212,.62) 0%, rgba(6,182,212,0) 56%),
        linear-gradient(135deg, var(--accent,#4f46e5) 0%, #7c3aed 100%);
      box-shadow:0 14px 32px -8px rgba(79,70,229,.52), 0 0 0 1px rgba(255,255,255,.22) inset;
      transition:transform .18s ease, box-shadow .22s ease, background .22s ease;}
    .fab::before{content:'';position:absolute;inset:-40%;pointer-events:none;
      background:conic-gradient(from 0deg,rgba(255,255,255,0) 0deg,rgba(125,211,252,.38) 90deg,rgba(255,255,255,0) 180deg,rgba(196,181,253,.32) 270deg,rgba(255,255,255,0) 360deg);
      animation:vdOrbSpin 8s linear infinite;}
    .fab::after{content:'';position:absolute;inset:3px;border-radius:50%;pointer-events:none;
      background:radial-gradient(circle at 30% 24%,rgba(255,255,255,.28) 0%,rgba(255,255,255,0) 52%);}
    @keyframes vdOrbSpin{to{transform:rotate(360deg);}}
    .fab:hover{transform:scale(1.06);
      box-shadow:0 18px 36px -8px rgba(79,70,229,.6), 0 0 0 1px rgba(255,255,255,.3) inset;}
    .fab:active{transform:scale(.95);}
    .fab:focus-visible{outline:3px solid rgba(99,102,241,.45);outline-offset:3px;}
    .orb-eq{position:relative;z-index:2;display:inline-flex;align-items:center;
      justify-content:center;gap:3.5px;height:26px;transition:opacity .16s ease, transform .18s ease;}
    .orb-eq i{display:block;width:3.5px;border-radius:999px;background:#fff;
      box-shadow:0 0 8px rgba(255,255,255,.45);animation:vdOrbBar 1.25s ease-in-out infinite;}
    .orb-eq i:nth-child(1){height:10px;animation-delay:0s;}
    .orb-eq i:nth-child(2){height:18px;animation-delay:.16s;}
    .orb-eq i:nth-child(3){height:24px;animation-delay:.32s;}
    .orb-eq i:nth-child(4){height:15px;animation-delay:.48s;}
    @keyframes vdOrbBar{
      0%,100%{transform:scaleY(.52);opacity:.82;}
      50%{transform:scaleY(1.08);opacity:1;}
    }
    .orb-close{position:absolute;z-index:2;width:22px;height:22px;opacity:0;
      transform:scale(.6) rotate(-45deg);transition:opacity .16s ease, transform .18s ease;}
    .panel.is-open .orb-eq{opacity:0;transform:scale(.65);}
    .panel.is-open .orb-close{opacity:1;transform:scale(1) rotate(0deg);}
    .panel.is-open .fab{background:linear-gradient(135deg,#0f172a 0%,#334155 100%);
      box-shadow:0 14px 30px -8px rgba(15,23,42,.52), 0 0 0 1px rgba(255,255,255,.16) inset;}
    .panel.is-open .fab::before{opacity:.25;}
    .lbl{position:absolute;bottom:20px;right:74px;background:#0f172a;color:#fff;
      font-size:12px;font-weight:600;padding:6px 11px;border-radius:9px;opacity:0;
      box-shadow:0 8px 20px -8px rgba(15,23,42,.45);
      pointer-events:none;transition:opacity .15s ease;white-space:nowrap;}
    .fabwrap:hover .lbl{opacity:1;}
    .panel.is-open .fabwrap:hover .lbl{opacity:0;}
    .close{position:absolute;top:8px;right:8px;z-index:2;width:26px;height:26px;border-radius:50%;
      border:0;background:rgba(15,23,42,.5);color:#fff;cursor:pointer;font-size:15px;line-height:1;
      display:grid;place-items:center;transition:background .15s ease;}
    .close:hover{background:rgba(15,23,42,.72);}
    @media (prefers-reduced-motion: reduce){
      .orb-ring,.fab::before,.orb-eq i{animation:none !important;}
      .orb-ring{opacity:.2;transform:scale(1);}
    }
  `;
  shadow.appendChild(style);

  const panel = document.createElement('div');
  panel.className = 'panel';
  if (/^#[0-9a-fA-F]{3,8}$/.test(cfg.accent)) {
    panel.style.setProperty('--accent', cfg.accent);
  }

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
  const ring1 = document.createElement('span');
  ring1.className = 'orb-ring r1';
  ring1.setAttribute('aria-hidden', 'true');
  const ring2 = document.createElement('span');
  ring2.className = 'orb-ring r2';
  ring2.setAttribute('aria-hidden', 'true');
  const lbl = document.createElement('span');
  lbl.className = 'lbl';
  lbl.textContent = cfg.title;
  const fab = document.createElement('button');
  fab.className = 'fab';
  fab.type = 'button';
  fab.setAttribute('aria-label', cfg.title);
  fab.setAttribute('aria-expanded', 'false');
  fab.innerHTML =
    '<span class="orb-eq" aria-hidden="true"><i></i><i></i><i></i><i></i></span>' +
    '<svg class="orb-close" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" ' +
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
  fabwrap.appendChild(ring1);
  fabwrap.appendChild(ring2);
  fabwrap.appendChild(lbl);
  fabwrap.appendChild(fab);
  panel.appendChild(fabwrap);
  shadow.appendChild(panel);

  (document.body || document.documentElement).appendChild(host);

  // ---- Open / close / toggle ---------------------------------------------
  let opened = false;
  const mobileMq = window.matchMedia ? window.matchMedia('(max-width: 640px)') : null;
  function isMobileViewport() {
    return mobileMq ? mobileMq.matches : window.innerWidth <= 640;
  }
  let mobileVvApplied = false;
  function clearMobileViewportOverride() {
    if (!mobileVvApplied) return;
    card.style.removeProperty('top');
    card.style.removeProperty('bottom');
    card.style.removeProperty('height');
    card.style.removeProperty('max-height');
    mobileVvApplied = false;
  }
  function syncMobileViewport() {
    if (!opened || !isMobileViewport() || !window.visualViewport) {
      clearMobileViewportOverride();
      return;
    }
    const vv = window.visualViewport;
    if (vv.scale && vv.scale > 1.05) return;
    const keyboardHeight = window.innerHeight - vv.height;
    if (keyboardHeight > 60) {
      const vvH = Math.round(vv.height);
      const vvTop = Math.round(vv.offsetTop || 0);
      if (vvTop > 0) {
        const topPx = Math.max(8, vvTop + 8);
        const hPx = Math.max(200, vvH - 16);
        card.style.setProperty('top', `${topPx}px`, 'important');
        card.style.setProperty('bottom', 'auto', 'important');
        card.style.setProperty('height', `${hPx}px`, 'important');
        card.style.setProperty('max-height', `${hPx}px`, 'important');
      } else {
        const safeH = `max(200px, calc(${vvH}px - max(8px, env(safe-area-inset-top)) - 8px))`;
        card.style.setProperty('top', 'max(8px, env(safe-area-inset-top))', 'important');
        card.style.setProperty('bottom', 'auto', 'important');
        card.style.setProperty('height', safeH, 'important');
        card.style.setProperty('max-height', safeH, 'important');
      }
      mobileVvApplied = true;
    } else {
      clearMobileViewportOverride();
    }
  }
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', syncMobileViewport);
    window.visualViewport.addEventListener('scroll', syncMobileViewport);
  }
  window.addEventListener('resize', syncMobileViewport);
  if (mobileMq) {
    if (mobileMq.addEventListener) mobileMq.addEventListener('change', syncMobileViewport);
    else if (mobileMq.addListener) mobileMq.addListener(syncMobileViewport);
  }

  function notifyFrameEndCall() {
    if (!iframe.contentWindow) return;
    try {
      iframe.contentWindow.postMessage({ type: 'voicedesk:end-call' }, widgetOrigin);
    } catch (_) {}
  }
  function open() {
    if (!iframe.src) {
      iframe.src = frameSrc; // first open: load the frame
    }
    card.classList.remove('hidden');
    panel.classList.add('is-open');
    host.classList.add('vd-open');
    fab.setAttribute('aria-expanded', 'true');
    fab.setAttribute('aria-label', 'Close ' + cfg.title);
    opened = true;
    syncMobileViewport();
  }
  function close(notifyFrame = true) {
    if (notifyFrame) notifyFrameEndCall();
    card.classList.add('hidden');
    panel.classList.remove('is-open');
    host.classList.remove('vd-open');
    fab.setAttribute('aria-expanded', 'false');
    fab.setAttribute('aria-label', cfg.title);
    opened = false;
    clearMobileViewportOverride();
  }
  function toggle() {
    if (opened) close(true);
    else open();
  }
  fab.addEventListener('click', toggle);
  closeBtn.addEventListener('click', () => close(true));
  // PostMessage lets the frame notify readiness (so we hide the fallback close
  // button) and ask the host to close on header × / End / session_ended.
  window.addEventListener('message', (ev) => {
    if (!ev.data || typeof ev.data !== 'object') return;
    if (widgetOrigin && widgetOrigin !== 'null' && ev.origin !== widgetOrigin) return;
    if (iframe.contentWindow && ev.source && ev.source !== iframe.contentWindow) return;
    if (ev.data.type === 'voicedesk:ready') {
      card.classList.add('has-frame-close');
      return;
    }
    if ((ev.data.type === 'voicedesk:close' || ev.data.type === 'voicedesk-close') && opened) {
      close(true);
    }
  });
})();
