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

import ipaddress
import os
import re
from typing import Any
from urllib.parse import urlencode, urlparse

from starlette.websockets import WebSocket

from app import db, security
from app.agent.niches import get_niche
from app.config import get_settings

WIDGET_TOKEN_TTL_SEC = security.WIDGET_TOKEN_TTL_SEC
LEAD_SOURCE_WIDGET = "website_widget"
LEAD_SOURCE_WIDGET_CHAT = "website_widget_chat"
VOICE_QUOTA_EXCEEDED_MSG = "Monthly voice quota reached. Chat mode remains available."

MAX_QUICK_CHIPS = 3
MAX_QUICK_CHIP_LEN = 48

DEFAULT_QUICK_CHIPS_BY_NICHE: dict[str, tuple[str, str, str]] = {
    "dental": ("Book Appointment", "Check Pricing", "Clinic Timings"),
    "skin_hair": ("Book Consultation", "Treatment Pricing", "Clinic Timings"),
    "real_estate": ("Schedule Site Visit", "Property Pricing", "Available Units"),
    "solar_interior": ("Free Site Survey", "Subsidy & Pricing", "Working Hours"),
    "loan_finance": ("Check Eligibility", "Interest Rates", "Request Callback"),
    "salon_spa": ("Book Appointment", "Service Pricing", "Salon Timings"),
    "coaching": ("Book Demo Class", "Course Fees", "Batch Timings"),
    "hospital": ("Book OPD Visit", "Department Info", "OPD Timings"),
    "software_agency": ("Book Discovery Call", "Pricing & Plans", "Working Hours"),
    "general": ("Book a Consultation", "Pricing & Plans", "Working Hours"),
}


def sanitize_quick_chips(raw: str | None) -> str:
    """Clean and normalize up to 3 comma-separated quick-reply starter chips."""
    if raw is None:
        return ""
    chips: list[str] = []
    for part in str(raw).split(","):
        cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", part)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if not cleaned:
            continue
        chips.append(cleaned[:MAX_QUICK_CHIP_LEN].rstrip())
        if len(chips) >= MAX_QUICK_CHIPS:
            break
    return ",".join(chips)


def resolve_quick_chips(raw_chips: str | None, niche_id: str | None = None) -> list[str]:
    """Return up to 3 starter chips from ``raw_chips`` or fall back to niche defaults."""
    sanitized = sanitize_quick_chips(raw_chips)
    if sanitized:
        return sanitized.split(",")[:MAX_QUICK_CHIPS]
    try:
        canonical = get_niche(niche_id)["id"] if niche_id else "general"
    except ValueError:
        canonical = "general"
    return list(DEFAULT_QUICK_CHIPS_BY_NICHE.get(canonical, DEFAULT_QUICK_CHIPS_BY_NICHE["general"]))

# Strict patterns to prevent CSP header injection, CSS injection, and malformed slugs.
_UNSAFE_ORIGIN_CHARS_RE = re.compile(r"[\s;\"'<>`\\*\x00-\x1f\x7f]")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_CLIENT_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_PHONE_ALLOWED_CHARS_RE = re.compile(r"^[0-9+\-\s()]+$")
_LOCAL_DEV_HTTP_HOSTS = frozenset({"localhost", "127.0.0.1"})


# ---------------------------------------------------------------------------
# Strict origin, color, and slug sanitizers
# ---------------------------------------------------------------------------
def normalize_slug(raw: str | None) -> str:
    """Validate and normalize a client slug (lowercase alphanumeric + hyphens)."""
    val = (raw or "").strip().lower()
    if not val or len(val) > 64 or not _CLIENT_SLUG_RE.match(val):
        raise ValueError(
            "Invalid slug: use lowercase letters, numbers, and hyphens only (1-64 chars, no leading/trailing hyphens)."
        )
    return val


def slugify_business_name(business_name: str, *, max_len: int = 58) -> str:
    """Derive a clean slug base from ``business_name``."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", (business_name or "").strip().lower()).strip("-")
    if not cleaned:
        cleaned = "client"
    return cleaned[:max_len].rstrip("-") or "client"


def generate_unique_slug(business_name: str) -> str:
    """Generate a slug from ``business_name`` that is not yet in ``clients``."""
    base = slugify_business_name(business_name)
    if not db.client_slug_exists(base):
        return base
    for suffix in range(2, 1000):
        candidate = f"{base[:max(1, 63 - len(str(suffix)))]}-{suffix}"
        if not db.client_slug_exists(candidate):
            return candidate
    raise ValueError("Could not generate a unique client slug")


def sanitize_brand_color(raw: str | None, *, default: str = "#6366f1") -> str:
    """Validate a CSS hex color (``#rgb`` or ``#rrggbb``) and normalize to ``#rrggbb``."""
    val = (raw or "").strip()
    if not val:
        return default
    if not _HEX_COLOR_RE.match(val):
        raise ValueError("brand_color must be a valid hex color like #6366f1 or #fff")
    val = val.lower()
    if len(val) == 4:
        val = f"#{val[1]*2}{val[2]*2}{val[3]*2}"
    return val


def sanitize_notify_phone(raw: str | None) -> str:
    """Validate and normalize an optional owner WhatsApp phone number to digits."""
    val = (raw or "").strip()
    if not val:
        return ""
    if not _PHONE_ALLOWED_CHARS_RE.match(val):
        raise ValueError("notify_phone must contain only digits (optional +, spaces, dashes, or parentheses)")
    digits = re.sub(r"\D+", "", val)
    if not (7 <= len(digits) <= 15):
        raise ValueError("notify_phone must contain 7 to 15 digits")
    return digits


def get_client_voice_quota(
    client: dict[str, Any],
    *,
    exclude_reservation_id: str | None = None,
) -> tuple[str, bool, int | None]:
    """Return ``(effective_mode, quota_exceeded, remaining_seconds)`` for a client.

    * ``monthly_voice_limit_mins == 0`` means unlimited voice usage
      (``remaining_seconds`` is ``None``).
    * When ``usage_month`` differs from the current UTC ``YYYY-MM``, persisted
      used seconds are treated as ``0`` (automatic month rollover).
    * Accounts for both persisted ``voice_seconds_used`` and active/pending
      in-flight voice reservations (excluding ``exclude_reservation_id`` when
      re-checking a token's own reservation).
    * When ``monthly_voice_limit_mins > 0`` and ``remaining_seconds <= 0``:
      - ``quota_exceeded`` is ``True``.
      - Configured ``mode == 'both'`` degrades ``effective_mode`` to ``'chat'``.
      - Configured ``mode == 'voice'`` stays ``'voice'`` (new voice sessions are
        blocked cleanly by token/WS gates).
    """
    configured_mode = str(client.get("mode") or "both").strip().lower()
    if configured_mode not in db.VALID_CLIENT_MODES:
        configured_mode = "both"

    raw_limit = client.get("monthly_voice_limit_mins")
    limit_mins = 150 if raw_limit is None else max(0, int(raw_limit))

    cur_month = db.current_usage_month()
    usage_month = str(client.get("usage_month") or "").strip()
    used_secs = max(0, int(client.get("voice_seconds_used") or 0)) if usage_month == cur_month else 0
    in_flight_secs = security.widget_in_flight_voice_seconds(
        client.get("slug"), exclude_id=exclude_reservation_id
    )
    effective_used = used_secs + in_flight_secs

    if limit_mins == 0:
        return configured_mode, False, None

    limit_secs = limit_mins * 60
    remaining = max(0, limit_secs - effective_used)
    quota_exceeded = remaining <= 0
    if quota_exceeded and configured_mode == "both":
        return "chat", True, 0
    return configured_mode, quota_exceeded, remaining


def get_effective_client_mode(
    client: dict[str, Any],
    *,
    exclude_reservation_id: str | None = None,
) -> tuple[str, bool]:
    """Return ``(effective_mode, quota_exceeded)`` for a client record."""
    effective_mode, quota_exceeded, _remaining = get_client_voice_quota(
        client, exclude_reservation_id=exclude_reservation_id
    )
    return effective_mode, quota_exceeded


def sanitize_origin(raw: str | None) -> str:
    """Normalize and strictly validate a website URL or origin to ``scheme://host[:port]``.

    Allows only ``https://`` origins, or ``http://localhost[:port]`` /
    ``http://127.0.0.1[:port]`` for local dev. Rejects spaces, semicolons,
    quotes, newlines, wildcards (``*``), control characters, userinfo, and
    malformed hosts to prevent CSP header injection.
    """
    if raw is None:
        raise ValueError("Origin cannot be empty")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("Origin contains disallowed control or newline characters")
    val = raw.strip(" \t")
    if not val:
        raise ValueError("Origin cannot be empty")
    if _UNSAFE_ORIGIN_CHARS_RE.search(val):
        raise ValueError("Origin contains disallowed characters (spaces, ;, quotes, newlines, or *)")

    parsed = urlparse(val)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"https", "http"}:
        raise ValueError("Origin must use https:// (or http://localhost / http://127.0.0.1 for local dev)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Origin must not contain credentials")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Origin contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Origin port must be between 1 and 65535")

    host = (parsed.hostname or "").lower()
    if not host or len(host) > 253:
        raise ValueError("Origin is missing a valid hostname")
    labels = host.split(".")
    if not all(_HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError("Origin hostname is invalid")
    if scheme == "http" and host not in _LOCAL_DEV_HTTP_HOSTS:
        raise ValueError("Only https:// origins are allowed (except http://localhost and http://127.0.0.1)")

    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def sanitize_allowed_origins(raw: str | None) -> str:
    """Validate and normalize a comma-separated string of origins."""
    if raw is None:
        return ""
    if any(ch in raw for ch in ("\r", "\n", ";", '"', "'", "*", "<", ">", "`", "\\")):
        raise ValueError("allowed_origins contains disallowed characters (;, quotes, newlines, or *)")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("allowed_origins contains disallowed control characters")
    out: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        cleaned = part.strip(" \t")
        if not cleaned:
            continue
        norm = sanitize_origin(cleaned)
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return ",".join(out)


def safe_origin_list(raw: str | None) -> list[str]:
    """Best-effort strict parse of stored ``allowed_origins`` (drops any invalid entry)."""
    if not raw:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        try:
            norm = sanitize_origin(part)
        except ValueError:
            continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


# ---------------------------------------------------------------------------
# Origins
# ---------------------------------------------------------------------------
def env_widget_allowed_origins() -> set[str]:
    """Normalized origins from ``WIDGET_ALLOWED_ORIGINS`` env var (never ``*``)."""
    return {
        clean
        for o in get_settings().widget_allowed_origin_set()
        if (clean := normalize_origin(o)) and clean != "*" and not _UNSAFE_ORIGIN_CHARS_RE.search(clean)
    }


def widget_allowed_origins() -> set[str]:
    """Combined dynamic allowlist: ``WIDGET_ALLOWED_ORIGINS`` + active DB clients."""
    combined = env_widget_allowed_origins()
    for raw in db.get_active_client_origins():
        try:
            combined.add(sanitize_origin(raw))
        except ValueError:
            continue
    return combined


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


def is_production_https() -> bool:
    """True when deployment config guarantees HTTPS in production.

    Returns ``True`` whenever ``PUBLIC_BASE_URL`` starts with ``https://``,
    ``RAILWAY_PUBLIC_DOMAIN`` is set, or ``ENVIRONMENT=production`` — so a
    spoofed ``X-Forwarded-Proto: http`` header can never downgrade cookie
    ``Secure`` flags or origin schemes in production.
    """
    pub = normalize_origin(get_settings().public_base_url).lower()
    if pub.startswith("https://"):
        return True
    if (os.environ.get("RAILWAY_PUBLIC_DOMAIN") or "").strip():
        return True
    return (os.environ.get("ENVIRONMENT") or "").strip().lower() == "production"


def validate_host_header(raw_host: str | None) -> str:
    """Strictly validate a ``Host`` header (no ``@``, spaces, slashes, or invalid chars)."""
    if raw_host is None:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_host):
        return ""
    val = raw_host.strip()
    if not val or _UNSAFE_ORIGIN_CHARS_RE.search(val):
        return ""
    if any(ch in val for ch in ("@", "/", "?", "#", ",")):
        return ""
    parsed = urlparse(f"http://{val}")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.path
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    hostname = (parsed.hostname or "").lower()
    if not hostname or len(hostname) > 253:
        return ""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        labels = hostname.split(".")
        if not all(_HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
            return ""
    return val


def canonical_public_base_url() -> str:
    """Return canonical origin from ``PUBLIC_BASE_URL`` or ``https://{RAILWAY_PUBLIC_DOMAIN}``.

    Returns ``""`` when neither environment variable provides a valid origin.
    """
    pub = normalize_origin(get_settings().public_base_url)
    if pub:
        parsed = urlparse(pub)
        scheme = (parsed.scheme or "").lower()
        if (
            scheme in {"http", "https"}
            and parsed.netloc
            and parsed.username is None
            and parsed.password is None
            and not parsed.path
            and not parsed.query
            and not parsed.fragment
        ):
            host_ok = validate_host_header(parsed.netloc)
            if host_ok:
                return f"{scheme}://{host_ok}"

    railway_raw = (os.environ.get("RAILWAY_PUBLIC_DOMAIN") or "").strip().rstrip("/")
    if railway_raw:
        if railway_raw.lower().startswith(("https://", "http://")):
            parsed = urlparse(railway_raw)
            host_ok = (
                validate_host_header(parsed.netloc)
                if parsed.netloc
                and parsed.username is None
                and parsed.password is None
                and not parsed.path
                and not parsed.query
                and not parsed.fragment
                else ""
            )
            if host_ok:
                return f"https://{host_ok}"
        else:
            host_ok = validate_host_header(railway_raw)
            if host_ok:
                return f"https://{host_ok}"
    return ""


def widget_public_root(request_headers: Any) -> str:
    """The public origin the served ``/widget.js`` embed must call back into.

    Resolution order (first usable source, never a loopback host and never
    an untrusted ``X-Forwarded-Host``):

      1. ``PUBLIC_BASE_URL`` when set;
      2. ``https://{RAILWAY_PUBLIC_DOMAIN}`` when auto-injected by Railway;
      3. the strictly validated plain ``Host`` header;
      4. scheme: forced ``https`` in production or for non-localhost hosts
         unless ``X-Forwarded-Proto`` is explicitly ``http`` (dev/test only).
    """
    candidate = canonical_public_base_url()
    if candidate:
        bare = _host_bare_name(candidate.split("://", 1)[-1])
        if bare.lower() not in _FORBIDDEN_WIDGET_HOSTS:
            return candidate

    host = validate_host_header(request_headers.get("host"))
    if not host:
        return ""
    bare = _host_bare_name(host)
    if bare.lower() in _FORBIDDEN_WIDGET_HOSTS:
        return ""
    fwd_proto = (request_headers.get("x-forwarded-proto") or "").strip().lower()
    scheme = "https" if (is_production_https() or fwd_proto != "http") else "http"
    return f"{scheme}://{host}"


def request_self_origins(headers: Any, *, url_scheme: str = "http") -> set[str]:
    """HTTP(S) origins identifying *this* deployment for same-origin iframe calls.

    Prefers canonical ``PUBLIC_BASE_URL`` / ``RAILWAY_PUBLIC_DOMAIN`` and never
    trusts an arbitrary ``X-Forwarded-Host``. Always emits ``http://`` or
    ``https://`` (never ``ws://``/``wss://``), per RFC 6455.
    """
    canonical = canonical_public_base_url()
    if canonical:
        return {canonical.lower()}

    host = validate_host_header(headers.get("host"))
    if not host:
        return set()
    forwarded_proto = (headers.get("x-forwarded-proto") or "").strip().lower()
    is_secure = (
        is_production_https()
        or forwarded_proto == "https"
        or (url_scheme or "").lower() in {"https", "wss"}
    )
    http_scheme = "https" if is_secure else "http"
    return {f"{http_scheme}://{host}".lower()}


# ---------------------------------------------------------------------------
# Client IP (single shared hardened helper in app.security)
# ---------------------------------------------------------------------------
def client_ip_from_headers(headers: Any, fallback_host: str | None = None) -> str:
    """Best-effort unspoofable client IP via :func:`app.security.extract_client_ip`."""
    return security.extract_client_ip(headers, fallback_host=fallback_host)


# ---------------------------------------------------------------------------
# Token issue / validate orchestration
# ---------------------------------------------------------------------------
def issue_widget_token(
    *,
    client_ip: str,
    origin: str,
    client_id: str | None = None,
) -> str:
    """Mint a single-use, HMAC-signed widget call token bound to (ip, origin[, client_id]).

    Valid for :data:`WIDGET_TOKEN_TTL_SEC` seconds; replay is prevented by
    the in-memory consumption registry in ``app.security``.
    """
    return security.widget_issue_token(
        client_ip,
        normalize_origin(origin),
        client_id=client_id,
    )


def validate_widget_token(
    token: str,
    *,
    client_ip: str,
    ws_origin: str | None = None,
    is_self_origin: bool = False,
    allowed_origins: set[str] | None = None,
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
    return _token_origin_binding_check(
        tok_origin,
        ws_origin,
        is_self_origin=is_self_origin,
        allowed_origins=allowed_origins,
    )


def widget_token_response_payload(
    token: str,
    *,
    ws_url: str,
    max_seconds: int,
) -> dict[str, Any]:
    s = get_settings()
    warn_at = min(max_seconds, max(5, max_seconds - 12))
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
def widget_config_public(*, niche_id: str | None = None) -> dict[str, Any]:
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
        "quick_chips": resolve_quick_chips("", niche_id or "general"),
    }


def widget_config_public_for_client(client: dict[str, Any]) -> dict[str, Any]:
    """Safe, secret-free public widget config for a specific active client."""
    s = get_settings()
    max_seconds = min(max(1, int(client.get("max_seconds") or 60)), 90)
    effective_mode, quota_exceeded = get_effective_client_mode(client)
    return {
        "enabled": bool(client.get("is_active")),
        "client": client["slug"],
        "business_name": client["business_name"],
        "niche": client["niche"],
        "brand_color": client["brand_color"],
        "default_language": client["default_language"],
        "mode": effective_mode,
        "quota_exceeded": quota_exceeded,
        "quick_chips": resolve_quick_chips(client.get("quick_chips"), client.get("niche")),
        "max_seconds": max_seconds,
        "wrap_up_seconds": max(5, max_seconds - 12),
        "max_concurrent": int(s.widget_max_concurrent or 3),
        "token_ttl_seconds": WIDGET_TOKEN_TTL_SEC,
        "turnstile_required": s.widget_turnstile_enabled,
        "turnstile_site_key": s.turnstile_site_key or "",
    }


def widget_client_embed_config(client: dict[str, Any]) -> dict[str, Any]:
    """Safe client payload injected into ``/widget.js?client=<slug>`` and ``/widget-frame``."""
    effective_mode, quota_exceeded = get_effective_client_mode(client)
    return {
        "slug": client["slug"],
        "business_name": client["business_name"],
        "niche": client["niche"],
        "brand_color": client["brand_color"],
        "mode": effective_mode,
        "quota_exceeded": quota_exceeded,
        "quick_chips": resolve_quick_chips(client.get("quick_chips"), client.get("niche")),
        "default_language": client["default_language"],
        "max_seconds": min(max(1, int(client.get("max_seconds") or 60)), 90),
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


def build_client_embed_snippet(server_origin: str, slug: str) -> str:
    """The 1-line universal embed snippet for a registered client."""
    return f'<script src="{server_origin}/widget.js?client={slug}" async></script>'


# ---------------------------------------------------------------------------
# Websocket handshake helpers
# ---------------------------------------------------------------------------
def ws_server_origin(websocket: WebSocket) -> str:
    """Effective HTTP(S) origin of this server for WebSocket ``Origin`` checks.

    Prefers canonical ``PUBLIC_BASE_URL`` / ``RAILWAY_PUBLIC_DOMAIN`` and never
    trusts an arbitrary ``X-Forwarded-Host``. Per RFC 6455, browsers always
    send ``http://`` or ``https://`` in the WebSocket handshake ``Origin``.
    """
    canonical = canonical_public_base_url()
    if canonical:
        return canonical
    host = validate_host_header(websocket.headers.get("host"))
    if not host:
        return ""
    forwarded_proto = (websocket.headers.get("x-forwarded-proto") or "").strip().lower()
    is_secure = (
        is_production_https()
        or forwarded_proto == "https"
        or websocket.url.scheme in {"https", "wss"}
    )
    scheme = "https" if is_secure else "http"
    return f"{scheme}://{host}"


def widget_ws_origin_ok(
    websocket: WebSocket,
    *,
    allowed_origins: set[str] | None = None,
    allow_self_parent: bool = False,
) -> tuple[bool, str]:
    """Validate the WS ``Origin`` (and optional ``parent_origin``) for /ws/widget-voice.

    A legitimate handshake comes from either:
      * our own ``/widget-frame`` document (``origin`` in
        :func:`request_self_origins`), or
      * a site listed in ``allowed_origins`` (defaulting to the dynamic global
        allowlist of ``WIDGET_ALLOWED_ORIGINS`` + active clients).

    When ``allow_self_parent=True`` (client mode), ``parent_origin`` may also
    match this server's own origin so ``/demo/<slug>`` always works.
    """
    allowed = widget_allowed_origins() if allowed_origins is None else allowed_origins
    self_origins = request_self_origins(websocket.headers, url_scheme=websocket.url.scheme)
    parent_allowed = allowed | self_origins if allow_self_parent else allowed

    parent_origin = normalize_origin(
        websocket.query_params.get("parent_origin")
        or websocket.query_params.get("origin")
    )
    if parent_origin and not origin_is_allowed(parent_origin, parent_allowed):
        return False, "parent origin not allowed"

    origin = normalize_origin(websocket.headers.get("origin"))
    if not origin:
        # Non-browser clients (server-to-server / test clients) carry no
        # Origin header; the token's IP + single-use binding still applies.
        return True, ""
    if origin_is_allowed(origin, allowed):
        return True, ""
    if origin_in_set(origin, self_origins):
        return True, ""
    return False, "disallowed origin"


def _token_origin_binding_check(
    token_origin: str | None,
    ws_origin: str | None,
    *,
    is_self_origin: bool = False,
    allowed_origins: set[str] | None = None,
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
    allowed = widget_allowed_origins() if allowed_origins is None else allowed_origins
    if origin_is_allowed(ws_origin, allowed):
        # Frameless: the socket opened by the embedding page must match the
        # origin the token was issued for.
        if normalize_origin(token_origin).lower() != ws_origin.lower():
            return False, "token origin mismatch"
        return True, ""
    # Frame handshake from our own /widget-frame host — binding already
    # verified at issue time; do not double-check against our own origin.
    return True, ""


def build_widget_ws_url(
    host: str,
    *,
    secure: bool,
    token: str,
    slot: str | None = None,
    client_id: str | None = None,
) -> str:
    """Build the wss/ws widget-voice URL the UI should connect to.

    ``slot`` is the concurrency slot reserved for this token; it is carried in
    the query string so the websocket handshake can claim the caller's slot
    without racing another concurrent caller for the last line.
    """
    scheme = "wss" if secure else "ws"
    params: list[tuple[str, str]] = [("token", token)]
    if slot:
        params.append(("slot", slot))
    if client_id:
        params.append(("client", client_id))
    return f"{scheme}://{host}/ws/widget-voice?{urlencode(params)}"


__all__ = [
    "DEFAULT_QUICK_CHIPS_BY_NICHE",
    "LEAD_SOURCE_WIDGET",
    "LEAD_SOURCE_WIDGET_CHAT",
    "MAX_QUICK_CHIPS",
    "VOICE_QUOTA_EXCEEDED_MSG",
    "WIDGET_TOKEN_TTL_SEC",
    "build_client_embed_snippet",
    "build_embed_snippet",
    "build_widget_ws_url",
    "canonical_public_base_url",
    "client_ip_from_headers",
    "env_widget_allowed_origins",
    "generate_unique_slug",
    "get_client_voice_quota",
    "get_effective_client_mode",
    "is_production_https",
    "issue_widget_token",
    "normalize_origin",
    "normalize_slug",
    "origin_in_set",
    "origin_is_allowed",
    "request_self_origins",
    "resolve_quick_chips",
    "safe_origin_list",
    "sanitize_allowed_origins",
    "sanitize_brand_color",
    "sanitize_notify_phone",
    "sanitize_origin",
    "sanitize_quick_chips",
    "slugify_business_name",
    "validate_host_header",
    "validate_widget_token",
    "widget_allowed_origins",
    "widget_client_embed_config",
    "widget_public_root",
    "widget_config_admin",
    "widget_config_public",
    "widget_config_public_for_client",
    "widget_token_response_payload",
    "widget_ws_origin_ok",
    "ws_server_origin",
]
