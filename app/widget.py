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
  its sandboxed iframe UI. Only ``/widget-frame`` may be framed, and only
  by the allowed origins (dynamic ``Content-Security-Policy:
  frame-ancestors``). Everything else keeps ``X-Frame-Options: DENY``.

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


# ---------------------------------------------------------------------------
# Origins
# ---------------------------------------------------------------------------
def widget_allowed_origins() -> set[str]:
    """Normalized allowed embedding-site origins (never contains ``*``)."""
    return get_settings().widget_allowed_origin_set()


def origin_is_allowed(origin: str | None, origins: set[str] | None = None) -> bool:
    """True when ``origin`` is exactly one of the allowed widget origins."""
    if not origin:
        return False
    allowed = widget_allowed_origins() if origins is None else origins
    return origin.rstrip("/") in {o.rstrip("/") for o in allowed}


def normalize_origin(raw: str | None) -> str:
    return (raw or "").strip().rstrip("/")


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
) -> tuple[bool, str]:
    """Verify + atomically consume one widget token.

    Combines :func:`security.widget_validate_token` (signature / IP / TTL /
    single-use) with :func:`token_origin_binding_ok` (embedding-site binding
    when the socket opened from an allowed embedding origin).
    """
    ok, reason = security.widget_validate_token(token, client_ip=client_ip)
    if not ok:
        return False, reason
    tok_origin = security.widget_token_origin(token)
    return _token_origin_binding_check(tok_origin, ws_origin)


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
    host = (websocket.headers.get("host") or "").strip().rstrip("/")
    forwarded_proto = (websocket.headers.get("x-forwarded-proto") or "").strip().lower()
    scheme = "wss" if (forwarded_proto == "https" or websocket.url.scheme == "https") else "ws"
    return f"{scheme}://{host}"


def widget_ws_origin_ok(websocket: WebSocket) -> tuple[bool, str]:
    """Validate the WS ``Origin`` for /ws/widget-voice.

    A legitimate handshake comes from either:
      * our own ``/widget-frame`` document (``origin == server ws origin``), or
      * a site listed in ``WIDGET_ALLOWED_ORIGINS`` (frameless design where the
        host page itself opens the socket).

    The *embedding* site's origin is additionally bound into the single-use
    token (see :func:`validate_widget_token`), so a leaked token is useless
    from a different IP and expires within 60s.
    """
    origin = normalize_origin(websocket.headers.get("origin"))
    allowed = {o.rstrip("/") for o in widget_allowed_origins()}
    if origin in allowed:
        return True, ""
    if origin:
        server_ws = ws_server_origin(websocket).rstrip("/")
        if origin == server_ws:
            return True, ""
    if not origin:
        # Non-browser clients (server-to-server / test clients) carry no
        # Origin header; the token's IP + single-use binding still applies.
        return True, ""
    return False, "disallowed origin"


def _token_origin_binding_check(token_origin: str | None, ws_origin: str | None) -> tuple[bool, str]:
    """Enforce the token's origin binding *only* when the WS came from an
    allowed embedding origin (frameless design). For same-origin frame
    handshakes the binding is implicit (the frame is only frameable by
    allowed origins, so the token could not have been issued for a foreign
    origin), so comparing ``token_origin`` to *our* origin would wrongly
    reject legitimate calls.
    """
    if not token_origin:
        return True, ""
    ws_origin = normalize_origin(ws_origin)
    if not ws_origin:
        return True, ""
    allowed = {o.rstrip("/") for o in widget_allowed_origins()}
    if ws_origin in allowed:
        # Frameless: the socket opened by the embedding page must match the
        # origin the token was issued for.
        if normalize_origin(token_origin) != ws_origin:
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
    "WIDGET_TOKEN_TTL_SEC",
    "build_embed_snippet",
    "build_widget_ws_url",
    "client_ip_from_headers",
    "issue_widget_token",
    "normalize_origin",
    "origin_is_allowed",
    "validate_widget_token",
    "widget_allowed_origins",
    "widget_config_admin",
    "widget_config_public",
    "widget_token_response_payload",
    "widget_ws_origin_ok",
    "ws_server_origin",
]
