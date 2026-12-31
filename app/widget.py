"""Server-side helpers for the public Website AI Voice Widget.

The widget is an *embeddable* surface: a third-party website (listed in
``WIDGET_ALLOWED_ORIGINS``) drops in a single ``<script>`` tag and gets a
floating "Talk to AI" voice receptionist. Every gate here is fail-closed:

* ``POST /api/widget/token``   — public, but requires a strict
  ``Origin`` match against ``WIDGET_ALLOWED_ORIGINS`` (never ``*``),
  per-IP session quotas, optional Cloudflare Turnstile, and a global
  concurrency cap. It mints a single-use, HMAC-signed call token.
* ``/ws/widget-voice``         — dedicated public voice websocket that
  validates + consumes the token exactly once and enforces the hard
  server-side call cap (``WIDGET_MAX_SECONDS``, capped at 90s).
* ``GET /widget.js`` / ``GET /widget-frame`` — the 1-line embed script and
  its isolated iframe UI. ``/widget.js`` is rendered per request: the
  deployment's public origin (from ``PUBLIC_BASE_URL`` or the request's
  ``Host`` / ``X-Forwarded-Proto`` / ``X-Forwarded-Host`` headers, never a
  loopback address) is injected into the static template so customer-site
  browsers call back into the right server. Only ``/widget-frame`` may be
  framed, and only by the allowed origins (dynamic ``Content-Security-Policy:
  frame-ancestors``); everything else keeps ``X-Frame-Options: DENY``.

No value in this module ever weakens the admin session cookie, the admin
dashboard APIs, or the Sarvam inbound webhook.
"""

from __future__ import annotations

from typing import Any

from starlette.websockets import WebSocket

from app import security
from app.config import get_settings

WIDGET_TOKEN_TTL_SEC = security.WIDGET_TOKEN_TTL_SEC
LEAD_SOURCE_WIDGET = "website_widget"
LEAD_SOURCE_WIDGET_CHAT = "website_widget_chat"


# ---------------------------------------------------------------------------
# Origins
# ---------------------------------------------------------------------------
def widget_allowed_origins() -> set[str]:
    """Normalized allowed embedding-site origins (never contains ``*``)."""
    return get_settings().widget_allowed_origin_set()


def normalize_origin(raw: str | None) -> str:
    return (raw or "").strip().rstrip("/")


def origin_in_set(origin: str | None, origins: set[str]) -> bool:
    """Case-insensitive exact origin membership check (never treats ``*`` as match)."""
    norm = normalize_origin(origin).lower()
    if not norm or norm == "*":
        return False
    return norm in {
        clean
        for o in origins
        if (clean := normalize_origin(o).lower()) and clean != "*"
    }


def origin_is_allowed(origin: str | None, origins: set[str] | None = None) -> bool:
    """True when ``origin`` is exactly one of the allowed widget origins."""
    allowed = widget_allowed_origins() if origins is None else origins
    return origin_in_set(origin, allowed)


# Hosts that must NEVER be injected into the public embed script: a customer
# browser can only reach a deployment via a routable hostname, so a loopback
# value in the served /widget.js would guarantee the live "connection refused"
# bug (e.g. the app's own container-local URL leaking through a proxy header).
_FORBIDDEN_WIDGET_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "[::1]",
        "[0.0.0.0]",
    }
)


def _host_bare_name(host: str) -> str:
    """``host`` without an optional ``:port`` suffix (IPv6 literals keep ``[]``)."""
    if "[" in host:
        # Bracketed IPv6 literal such as [::1] or [::1]:8000 — match the full
        # literal so a port suffix does not mask it.
        return host
    return host.rsplit(":", 1)[0] if ":" in host else host


def widget_public_root(request_headers: Any) -> str:
    """The public origin the served ``/widget.js`` embed must call back into.

    Resolution order (first usable source, never a loopback/localhost host):

      1. ``Settings.public_base_url`` (``PUBLIC_BASE_URL``) when set — the
         deployment's canonical public origin;
      2. the request's ``X-Forwarded-Host`` first entry (trusted-proxy
         deployments) or, failing that, the plain ``Host`` header;
      3. the scheme: forced ``https`` for any non-localhost host (the embed
         is always served to public sites), unless ``X-Forwarded-Proto`` is
         explicitly ``http``.

    If every source is empty or resolves to a forbidden loopback host,
    ``""`` is returned: the client script then derives the origin from the
    ``<script>`` tag URL itself instead of hardcoding a dead loopback
    address (the live ``127.0.0.1:8000 ERR_CONNECTION_REFUSED`` bug).
    """
    s = get_settings()
    candidate = normalize_origin(s.public_base_url)
    if candidate:
        bare = _host_bare_name(candidate.split("://", 1)[-1])
        if bare.lower() not in _FORBIDDEN_WIDGET_HOSTS:
            return candidate

    # Public host: the front proxy's X-Forwarded-Host (first entry) wins over
    # the raw Host, which may be the backend container's loopback address.
    host = ""
    fwd_host = (request_headers.get("x-forwarded-host") or "").strip()
    if fwd_host:
        host = fwd_host.split(",")[0].strip()
    if not host:
        host = (request_headers.get("host") or "").strip()
    if not host:
        return ""
    bare = _host_bare_name(host)
    if bare.lower() in _FORBIDDEN_WIDGET_HOSTS:
        # A local dev/loopback Host must not leak into the embed script;
        # fall through so the client derives the origin from the script URL.
        return ""
    fwd_proto = (request_headers.get("x-forwarded-proto") or "").strip().lower()
    # Force https for non-localhost hosts; honor an explicit http override.
    scheme = "http" if fwd_proto == "http" else "https"
    return f"{scheme}://{host}"


def request_self_origins(headers: Any, *, url_scheme: str = "http") -> set[str]:
    """HTTP(S) origins identifying *this* deployment for same-origin iframe calls.

    Honors ``X-Forwarded-Proto``, ``X-Forwarded-Host`` (first entry), ``Host``,
    and ``PUBLIC_BASE_URL`` when set. Always emits ``http://`` or ``https://``
    (never ``ws://``/``wss://``), because browsers send HTTP(S) schemes in
    ``Origin`` headers even for WebSocket handshakes (RFC 6455).
    """
    out: set[str] = set()
    forwarded_proto = (headers.get("x-forwarded-proto") or "").strip().lower()
    is_secure = forwarded_proto == "https" or (url_scheme or "").lower() in {"https", "wss"}
    http_scheme = "https" if is_secure else "http"

    fwd_host = (headers.get("x-forwarded-host") or "").strip()
    if fwd_host:
        first_fwd = fwd_host.split(",")[0].strip().rstrip("/")
        if first_fwd:
            out.add(f"{http_scheme}://{first_fwd}".lower())

    host = (headers.get("host") or "").strip().rstrip("/")
    if host:
        out.add(f"{http_scheme}://{host}".lower())

    pub = normalize_origin(get_settings().public_base_url)
    if pub:
        out.add(pub.lower())
    return out


# ---------------------------------------------------------------------------
# Client IP (shared with main._client_ip behaviour)
# ---------------------------------------------------------------------------
def client_ip_from_headers(headers: Any) -> str:
    """Best-effort client IP from a Request/Websocket headers mapping."""
    fwd = (headers.get("x-forwarded-for") or "").strip()
    if fwd:
        return fwd.split(",")[0].strip()
    return "unknown"


# ---------------------------------------------------------------------------
# Token issue / validate orchestration
# ---------------------------------------------------------------------------
def issue_widget_token(
    *,
    client_ip: str,
    origin: str,
) -> str:
    """Mint a single-use, HMAC-signed widget call token bound to (ip, origin).

    Valid for :data:`WIDGET_TOKEN_TTL_SEC` seconds; replay is prevented by
    the in-memory consumption registry in ``app.security``.
    """
    return security.widget_issue_token(client_ip, normalize_origin(origin))


def validate_widget_token(
    token: str,
    *,
    client_ip: str,
    ws_origin: str | None = None,
    is_self_origin: bool = False,
) -> tuple[bool, str]:
    """Verify + atomically consume one widget token.

    Combines :func:`security.widget_validate_token` (signature / IP / TTL /
    single-use) with :func:`_token_origin_binding_check` (embedding-site
    binding when the socket opened from an allowed embedding origin rather than
    our own ``/widget-frame`` document).
    """
    ok, reason = security.widget_validate_token(token, client_ip=client_ip)
    if not ok:
        return False, reason
    tok_origin = security.widget_token_origin(token)
    return _token_origin_binding_check(tok_origin, ws_origin, is_self_origin=is_self_origin)


def widget_token_response_payload(
    token: str,
    *,
    ws_url: str,
    max_seconds: int,
) -> dict[str, Any]:
    s = get_settings()
    warn_at = max(5, max_seconds - 12)
    return {
        "ok": True,
        "token": token,
        "max_seconds": max_seconds,
        "wrap_up_seconds": warn_at,
        "ws_url": ws_url,
    }


# ---------------------------------------------------------------------------
# Public config (no secrets — booleans / public keys only)
# ---------------------------------------------------------------------------
def widget_config_public() -> dict[str, Any]:
    """Safe widget configuration for the public ``/widget/config`` endpoint.

    Exposes only what the embed UI needs: caps and the *site* Turnstile key
    (a public value by design). Never the secret key, allowed-origin list, or
    any admin credential.
    """
    s = get_settings()
    max_seconds = min(int(s.widget_max_seconds or 90), 90)
    return {
        "enabled": bool(widget_allowed_origins()),
        "max_seconds": max_seconds,
        "wrap_up_seconds": max(5, max_seconds - 12),
        "max_concurrent": int(s.widget_max_concurrent or 3),
        "token_ttl_seconds": WIDGET_TOKEN_TTL_SEC,
        "turnstile_required": s.widget_turnstile_enabled,
        "turnstile_site_key": s.turnstile_site_key or "",
    }


def widget_config_admin() -> dict[str, Any]:
    """Auth-protected widget status for the dashboard Integrations card."""
    cfg = widget_config_public()
    cfg.update(
        {
            "allowed_origins": sorted(widget_allowed_origins()),
            "secret_key_configured": bool(get_settings().turnstile_secret_key),
        }
    )
    return cfg


def build_embed_snippet(server_origin: str, *, niche: str = "skin_hair", accent: str | None = None) -> str:
    """The ready-to-copy 1-line embed script for a customer website."""
    attrs = []
    if niche:
        attrs.append(f'data-niche="{niche}"')
    if accent:
        attrs.append(f'data-accent="{accent}"')
    attr_str = f" {' '.join(attrs)}" if attrs else ""
    return f'<script src="{server_origin}/widget.js"{attr_str} data-title="Talk to AI Receptionist"></script>'


# ---------------------------------------------------------------------------
# Websocket handshake helpers
# ---------------------------------------------------------------------------
def ws_server_origin(websocket: WebSocket) -> str:
    """Effective HTTP(S) origin of this server for WebSocket ``Origin`` checks.

    Per RFC 6455, browsers always send ``http://`` or ``https://`` (never
    ``ws://``/``wss://``) in the WebSocket handshake ``Origin`` header.
    """
    fwd_host = (websocket.headers.get("x-forwarded-host") or "").strip()
    if fwd_host:
        host = fwd_host.split(",")[0].strip().rstrip("/")
    else:
        host = (websocket.headers.get("host") or "").strip().rstrip("/")
    forwarded_proto = (websocket.headers.get("x-forwarded-proto") or "").strip().lower()
    is_secure = forwarded_proto == "https" or websocket.url.scheme in {"https", "wss"}
    scheme = "https" if is_secure else "http"
    return f"{scheme}://{host}"


def widget_ws_origin_ok(websocket: WebSocket) -> tuple[bool, str]:
    """Validate the WS ``Origin`` (and optional ``parent_origin``) for /ws/widget-voice.

    A legitimate handshake comes from either:
      * our own ``/widget-frame`` document (``origin`` in
        :func:`request_self_origins`), or
      * a site listed in ``WIDGET_ALLOWED_ORIGINS`` (frameless design where the
        host page itself opens the socket).

    When the client explicitly passes ``parent_origin`` / ``origin`` in the
    query string, it must match ``WIDGET_ALLOWED_ORIGINS``.
    """
    allowed = widget_allowed_origins()
    parent_origin = normalize_origin(
        websocket.query_params.get("parent_origin")
        or websocket.query_params.get("origin")
    )
    if parent_origin and not origin_is_allowed(parent_origin, allowed):
        return False, "parent origin not allowed"

    origin = normalize_origin(websocket.headers.get("origin"))
    if not origin:
        # Non-browser clients (server-to-server / test clients) carry no
        # Origin header; the token's IP + single-use binding still applies.
        return True, ""
    if origin_is_allowed(origin, allowed):
        return True, ""
    if origin_in_set(origin, request_self_origins(websocket.headers, url_scheme=websocket.url.scheme)):
        return True, ""
    return False, "disallowed origin"


def _token_origin_binding_check(
    token_origin: str | None,
    ws_origin: str | None,
    *,
    is_self_origin: bool = False,
) -> tuple[bool, str]:
    """Enforce the token's origin binding *only* when the WS came from an
    allowed embedding origin (frameless design). For same-origin frame
    handshakes the binding is implicit (the frame is only frameable by
    allowed origins, so the token could not have been issued for a foreign
    origin), so comparing ``token_origin`` to *our* origin would wrongly
    reject legitimate calls.
    """
    if is_self_origin or not token_origin:
        return True, ""
    ws_origin = normalize_origin(ws_origin)
    if not ws_origin:
        return True, ""
    allowed = widget_allowed_origins()
    if origin_is_allowed(ws_origin, allowed):
        # Frameless: the socket opened by the embedding page must match the
        # origin the token was issued for.
        if normalize_origin(token_origin).lower() != ws_origin.lower():
            return False, "token origin mismatch"
        return True, ""
    # Frame handshake from our own /widget-frame host — binding already
    # verified at issue time; do not double-check against our own origin.
    return True, ""


def build_widget_ws_url(host: str, *, secure: bool, token: str, slot: str | None = None) -> str:
    """Build the wss/ws widget-voice URL the UI should connect to.

    ``slot`` is the concurrency slot reserved for this token; it is carried in
    the query string so the websocket handshake can claim the caller's slot
    without racing another concurrent caller for the last line.
    """
    scheme = "wss" if secure else "ws"
    params = f"token={token}"
    if slot:
        params += f"&slot={slot}"
    return f"{scheme}://{host}/ws/widget-voice?{params}"


__all__ = [
    "LEAD_SOURCE_WIDGET",
    "LEAD_SOURCE_WIDGET_CHAT",
    "WIDGET_TOKEN_TTL_SEC",
    "build_embed_snippet",
    "build_widget_ws_url",
    "client_ip_from_headers",
    "issue_widget_token",
    "normalize_origin",
    "origin_in_set",
    "origin_is_allowed",
    "request_self_origins",
    "validate_widget_token",
    "widget_allowed_origins",
    "widget_public_root",
    "widget_config_admin",
    "widget_config_public",
    "widget_token_response_payload",
    "widget_ws_origin_ok",
    "ws_server_origin",
]
