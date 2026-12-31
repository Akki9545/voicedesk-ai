"""Server-side authentication, session management, rate limiting, SSRF
guards, and hardening middleware for the VoiceDesk AI dashboard.

Design notes
------------
* Admin credentials come exclusively from the environment: ``ADMIN_USERNAME``
  (default ``admin``) and ``ADMIN_PASSWORD``. If ``ADMIN_PASSWORD`` is empty
  or unset, login is **fail-closed** — every login attempt is rejected.
* Passwords may be supplied in hashed form
  (``pbkdf2_sha256$<iters>$<salt_b64>$<hash_b64>``) so a leaked ``.env``
  does not hand over a usable plaintext password. Verification is
  constant-time via :func:`hmac.compare_digest`.
* Session tokens are ``secrets.token_urlsafe(32)``; only their SHA-256 hash
  is persisted in the SQLite ``sessions`` table, so a database leak does not
  reveal live session tokens.
* Login rate limiting is per-IP with a lockout: ``LOGIN_RATE_MAX_ATTEMPTS``
  (default 5) failures inside ``LOGIN_RATE_WINDOW_SEC`` (default 300s) locks
  the IP out until the window expires.
* Outbound CRM webhook delivery is guarded against SSRF: loopback, private,
  link-local and cloud-metadata targets are rejected. The built-in internal
  test receiver is a sanctioned exception and is delivered *in-process*
  (no unrestricted server-side HTTP call to arbitrary localhost URLs).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from app import db

# ---------------------------------------------------------------------------
# Tunables (env-overridable)
# ---------------------------------------------------------------------------
SESSION_COOKIE_NAME = "voicedesk_session"
SESSION_COOKIE_MAX_AGE = timedelta(hours=24)
REMEMBER_COOKIE_MAX_AGE = timedelta(days=7)
PORTAL_SESSION_COOKIE_NAME = "vd_portal_session"
PORTAL_SESSION_MAX_AGE_SEC = 7 * 24 * 3600
PORTAL_LOGIN_RATE_MAX_ATTEMPTS = int(os.environ.get("PORTAL_LOGIN_RATE_MAX_ATTEMPTS", "10"))
PORTAL_LOGIN_RATE_WINDOW_SEC = int(os.environ.get("PORTAL_LOGIN_RATE_WINDOW_SEC", "900"))
LOGIN_RATE_MAX_ATTEMPTS = int(os.environ.get("LOGIN_RATE_MAX_ATTEMPTS", "5"))
LOGIN_RATE_WINDOW_SEC = int(os.environ.get("LOGIN_RATE_WINDOW_SEC", "300"))
SARVAM_LEAD_RATE_MAX_ATTEMPTS = int(os.environ.get("SARVAM_LEAD_RATE_MAX_ATTEMPTS", "60"))
SARVAM_LEAD_RATE_WINDOW_SEC = int(os.environ.get("SARVAM_LEAD_RATE_WINDOW_SEC", "60"))
TEST_RECEIVER_MAX_BODY_BYTES = int(os.environ.get("TEST_RECEIVER_MAX_BODY_BYTES", str(64 * 1024)))
TEST_RECEIVER_RATE_MAX_ATTEMPTS = int(os.environ.get("TEST_RECEIVER_RATE_MAX_ATTEMPTS", "20"))
TEST_RECEIVER_RATE_WINDOW_SEC = float(os.environ.get("TEST_RECEIVER_RATE_WINDOW_SEC", "60"))
TEST_RECEIVER_MAX_PREVIEW_CHARS = int(os.environ.get("TEST_RECEIVER_MAX_PREVIEW_CHARS", "4096"))
WS_MAX_GLOBAL_SESSIONS = int(os.environ.get("WS_MAX_GLOBAL_SESSIONS", "16"))
WS_MAX_PER_SESSION_SESSIONS = int(os.environ.get("WS_MAX_PER_SESSION_SESSIONS", "2"))
MAX_REQUEST_BODY_BYTES = int(os.environ.get("MAX_REQUEST_BODY_BYTES", str(1024 * 1024)))

# ---------------------------------------------------------------------------
# Public website voice-widget tunables (see POST /api/widget/token + /ws/widget-voice)
# ---------------------------------------------------------------------------
# Widget call tokens are single-use, bound to the issuing client IP + allowed
# origin, and valid for exactly this many seconds.
WIDGET_TOKEN_TTL_SEC = int(os.environ.get("WIDGET_TOKEN_TTL_SEC", "60"))
# Per-IP widget session quotas: at most N per rolling hour, M per rolling day.
WIDGET_RATE_MAX_PER_HOUR = int(os.environ.get("WIDGET_RATE_MAX_PER_HOUR", "3"))
WIDGET_RATE_MAX_PER_DAY = int(os.environ.get("WIDGET_RATE_MAX_PER_DAY", "10"))
WIDGET_RATE_WINDOW_HOUR_SEC = 3600.0
WIDGET_RATE_WINDOW_DAY_SEC = 86400.0
WIDGET_MAX_CONCURRENT = int(os.environ.get("WIDGET_MAX_CONCURRENT", "3"))
# Hard billing cap for public widget calls — a concurrency slot can never run
# past the call cap plus a small grace window.
WIDGET_MAX_SECONDS = int(os.environ.get("WIDGET_MAX_SECONDS", "90"))
# Public widget text-chat tunables (see POST /api/widget/chat).
WIDGET_CHAT_RATE_MAX_PER_HOUR = int(os.environ.get("WIDGET_CHAT_RATE_MAX_PER_HOUR", "20"))
WIDGET_CHAT_RATE_WINDOW_HOUR_SEC = 3600.0
WIDGET_CHAT_SESSION_TTL_SEC = int(os.environ.get("WIDGET_CHAT_SESSION_TTL_SEC", "1800"))
WIDGET_CHAT_MAX_HISTORY_TURNS = int(os.environ.get("WIDGET_CHAT_MAX_HISTORY_TURNS", "12"))
WIDGET_CHAT_MAX_SESSIONS = int(os.environ.get("WIDGET_CHAT_MAX_SESSIONS", "5000"))
# Internal mode flag: when true, the built-in test-receiver URL is allowed
# and delivered in-process instead of via a server-side HTTP call.
WEBHOOK_INTERNAL_MODE = os.environ.get("WEBHOOK_INTERNAL_MODE", "1").strip().lower() in {
    "1", "true", "yes", "on",
}
# The built-in echo endpoint path (same service, same deployment).
BUILTIN_RECEIVER_PATH = "/api/webhook/test-receiver"


def _env(key: str, default: str | None = None) -> str | None:
    val = os.environ.get(key)
    if val is None or val == "":
        return default
    return val


def get_admin_username() -> str:
    return _env("ADMIN_USERNAME", "admin") or "admin"


def get_admin_password() -> str:
    """Return the raw admin password value (plaintext or pbkdf2 hash)."""
    return _env("ADMIN_PASSWORD") or ""


def get_session_secret() -> str:
    """Return the ``SESSION_SECRET`` used to key session-token hashes.

    When set, token hashes are HMAC-SHA256 under this secret so a leaked
    database cannot be used to forge live session tokens. When unset, falls
    back to plain SHA-256 (still safe to store, weaker to abuse) and the
    startup log warns about it.
    """
    return _env("SESSION_SECRET") or ""


def session_secret_configured() -> bool:
    return bool(get_session_secret())


def verify_admin_password(candidate: str) -> bool:
    """Constant-time check of ``candidate`` against the configured password.

    Supports a plaintext value (``compare_digest``) or a hashed value in the
    format ``pbkdf2_sha256$<iters>$<salt_b64>$<digest_b64>``.
    Returns False (fail closed) when no password is configured.
    """
    expected = get_admin_password()
    if not expected:
        return False
    candidate_b = candidate.encode("utf-8")
    if expected.startswith("pbkdf2_sha256$"):
        parts = expected.split("$")
        if len(parts) != 4:
            return False
        try:
            iterations = int(parts[1])
            salt = base64.b64decode(parts[2])
            stored = base64.b64decode(parts[3])
        except (ValueError, base64.binascii.Error):
            return False
        if iterations <= 0:
            return False
        derived = hashlib.pbkdf2_hmac("sha256", candidate_b, salt, iterations)
        return hmac.compare_digest(derived, stored)
    return hmac.compare_digest(expected.encode("utf-8"), candidate_b)


def hash_password(plain: str, *, iterations: int = 200_000, salt: bytes | None = None) -> str:
    """Hash a password for use in ``ADMIN_PASSWORD`` (pbkdf2-sha256)."""
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(derived).decode("ascii"),
    )


# ---------------------------------------------------------------------------
# Session store (SQLite-backed, survives restarts, invalidable on logout)
# ---------------------------------------------------------------------------
def _token_hash(token: str) -> str:
    """Hash a raw session token for storage.

    When ``SESSION_SECRET`` is configured, hashing is keyed (HMAC-SHA256,
    result prefixed ``k1$``) so a leaked database cannot be replayed into
    live sessions. Falls back to plain SHA-256 (no prefix) when unset.
    Rotating the scheme invalidates existing sessions (forced re-login).
    """
    raw = token.encode("utf-8")
    secret = get_session_secret()
    if secret:
        return "k1$" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return hashlib.sha256(raw).hexdigest()


def new_session(username: str, *, remember: bool = False) -> tuple[str, datetime]:
    """Create a session: token_urlsafe(32) token, SHA-256 hash persisted to DB.

    Returns ``(token, expires_at_utc)``.
    """
    token = secrets.token_urlsafe(32)
    delta = REMEMBER_COOKIE_MAX_AGE if remember else SESSION_COOKIE_MAX_AGE
    expires_at = datetime.now(timezone.utc) + delta
    db.create_session(
        _token_hash(token),
        username,
        expires_at.isoformat(),
    )
    return token, expires_at


def get_session_row(token: str | None) -> dict[str, Any] | None:
    """Validate a raw session token against the DB (expired => None)."""
    if not token:
        return None
    return db.get_session(_token_hash(token))


def destroy_session(token: str | None) -> None:
    if not token:
        return
    try:
        db.delete_session(_token_hash(token))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Login rate limiter (per-IP lockout)
# ---------------------------------------------------------------------------
_lock = threading.Lock()
_failed_logins: dict[str, deque[float]] = defaultdict(deque)


def trusted_proxy_hops() -> int:
    """Return number of trusted reverse-proxy hops (default ``1`` for Railway)."""
    raw = os.environ.get("TRUSTED_PROXY_HOPS", "1").strip()
    if not raw:
        return 1
    try:
        hops = int(raw)
    except ValueError:
        return 1
    return max(0, hops)


def _normalize_ip_literal(candidate: str | None) -> str | None:
    """Return normalized IPv4/IPv6 string if ``candidate`` is a valid IP, else None."""
    text = (candidate or "").strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _header_values(headers: Any, name: str) -> list[str]:
    """Read all values of header ``name`` (handles Starlette ``Headers`` and plain dicts)."""
    if headers is None:
        return []
    if hasattr(headers, "getlist"):
        return list(headers.getlist(name))
    val = headers.get(name)
    if val is None and name.lower() != name:
        val = headers.get(name.lower())
    if val is None and hasattr(headers, "items"):
        target = name.lower()
        for k, v in headers.items():
            if str(k).lower() == target:
                val = v
                break
    return [str(val)] if val else []


def extract_client_ip(headers: Any, fallback_host: str | None = None) -> str:
    """Extract an unspoofable client IP from the right side of ``X-Forwarded-For``.

    With ``TRUSTED_PROXY_HOPS=N`` (default ``1`` for Railway/single proxy),
    selects ``parts[-N]`` from all ``X-Forwarded-For`` header values combined
    and validates it as a real IPv4/IPv6 address. Prepended spoofed entries
    on the left are ignored. When ``X-Forwarded-For`` is missing, shorter than
    ``N``, invalid, or ``TRUSTED_PROXY_HOPS=0``, falls back to
    ``fallback_host`` (``request.client.host``) or ``"unknown"``.
    """
    hops = trusted_proxy_hops()
    if hops > 0:
        raw_values = _header_values(headers, "x-forwarded-for")
        parts = [
            p.strip()
            for raw in raw_values
            for p in raw.split(",")
            if p.strip()
        ]
        if len(parts) >= hops:
            candidate = _normalize_ip_literal(parts[-hops])
            if candidate is not None:
                return candidate
    fb = (fallback_host or "").strip()
    if fb:
        return _normalize_ip_literal(fb) or fb
    return "unknown"


def _prune(now: float, q: deque[float], window: float) -> None:
    while q and (now - q[0]) > window:
        q.popleft()


def login_rate_limited(client_ip: str) -> bool:
    """True when the IP has >= MAX_ATTEMPTS failures inside the window."""
    with _lock:
        q = _failed_logins[client_ip]
        _prune(time.time(), q, LOGIN_RATE_WINDOW_SEC)
        return len(q) >= LOGIN_RATE_MAX_ATTEMPTS


def login_rate_lockout_remaining(client_ip: str) -> float:
    """Seconds until the lockout window resets (0 when not locked out)."""
    with _lock:
        q = _failed_logins[client_ip]
        _prune(time.time(), q, LOGIN_RATE_WINDOW_SEC)
        if len(q) < LOGIN_RATE_MAX_ATTEMPTS:
            return 0.0
        return max(0.0, LOGIN_RATE_WINDOW_SEC - (time.time() - q[0]))


def record_login_failure(client_ip: str) -> None:
    with _lock:
        q = _failed_logins[client_ip]
        q.append(time.time())
        _prune(time.time(), q, LOGIN_RATE_WINDOW_SEC)


def reset_login_failures(client_ip: str) -> None:
    with _lock:
        _failed_logins.pop(client_ip, None)


# ---------------------------------------------------------------------------
# Client Portal auth (strictly isolated from admin sessions)
# ---------------------------------------------------------------------------
_PORTAL_PIN_RE = re.compile(r"^\d{6}$")
_failed_portal_logins: dict[str, deque[float]] = defaultdict(deque)


def is_valid_portal_pin(pin: str | None) -> bool:
    """True when ``pin`` is exactly 6 ASCII digits."""
    return bool(pin and _PORTAL_PIN_RE.match(pin.strip()))


def generate_portal_pin() -> str:
    """Generate a cryptographically random 6-digit numeric PIN string."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_portal_pin(pin: str, *, iterations: int = 200_000) -> str:
    """Hash a 6-digit client portal PIN with salted PBKDF2-SHA256."""
    cleaned = (pin or "").strip()
    if not _PORTAL_PIN_RE.match(cleaned):
        raise ValueError("Portal PIN must be exactly 6 digits.")
    return hash_password(cleaned, iterations=iterations)


def verify_portal_pin(candidate: str | None, stored_hash: str | None) -> bool:
    """Constant-time verification of a 6-digit portal PIN against its salted hash."""
    cleaned = (candidate or "").strip()
    expected = (stored_hash or "").strip()
    if not expected or not expected.startswith("pbkdf2_sha256$"):
        return False
    parts = expected.split("$")
    if len(parts) != 4:
        return False
    try:
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2])
        stored = base64.b64decode(parts[3])
    except (ValueError, base64.binascii.Error):
        return False
    if iterations <= 0 or not salt or not stored:
        return False
    derived = hashlib.pbkdf2_hmac("sha256", cleaned.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, stored)


def _portal_signing_key() -> bytes:
    return _widget_signing_key()


def _portal_cookie_signature(payload_b64: str) -> str:
    msg = b"vd_portal_session:v1:" + payload_b64.encode("ascii")
    return hmac.new(_portal_signing_key(), msg, hashlib.sha256).hexdigest()


def create_portal_session_cookie(slug: str, *, ttl_sec: int = PORTAL_SESSION_MAX_AGE_SEC) -> str:
    """Mint an HMAC-SHA256 signed ``vd_portal_session`` value scoped strictly to ``slug``."""
    norm_slug = (slug or "").strip().lower()
    if not norm_slug:
        raise ValueError("Portal session slug cannot be empty.")
    exp = int(time.time()) + max(60, int(ttl_sec))
    raw_json = json.dumps({"slug": norm_slug, "exp": exp}, separators=(",", ":"), sort_keys=True)
    payload_b64 = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii").rstrip("=")
    sig = _portal_cookie_signature(payload_b64)
    return f"{payload_b64}.{sig}"


def verify_portal_session_cookie(cookie_value: str | None) -> dict[str, Any] | None:
    """Verify and decode a ``vd_portal_session`` cookie; returns ``{slug, exp}`` or None."""
    if not cookie_value or "." not in cookie_value:
        return None
    parts = cookie_value.split(".")
    if len(parts) != 2:
        return None
    payload_b64, sig = parts
    if not payload_b64 or not sig:
        return None
    try:
        expected_sig = _portal_cookie_signature(payload_b64)
    except UnicodeEncodeError:
        return None
    if not hmac.compare_digest(expected_sig, sig):
        return None
    padded = payload_b64 + ("=" * ((4 - len(payload_b64) % 4) % 4))
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    slug = data.get("slug")
    exp = data.get("exp")
    if not isinstance(slug, str) or not slug.strip():
        return None
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return None
    if float(exp) <= time.time():
        return None
    return {"slug": slug.strip().lower(), "exp": int(exp)}


# ---------------------------------------------------------------------------
# Phase 3C: per-client SSO integration keys + signed portal-sso tokens
# ---------------------------------------------------------------------------
INTEGRATION_KEY_PREFIX = "vd_live_"
_INTEGRATION_KEY_SALT = b"voicedesk:integration_key:v1"
_INTEGRATION_KEY_ITERATIONS = 100_000
_PORTAL_SSO_TTL_SEC = 3600  # 60 minutes


def generate_integration_key() -> str:
    """Mint a cryptographically strong per-client SSO key: ``vd_live_`` + 32 hex chars."""
    return f"{INTEGRATION_KEY_PREFIX}{secrets.token_hex(16)}"


def hash_integration_key(key: str) -> str:
    """Return a deterministic salted PBKDF2-SHA256 digest of an integration key.

    Uses a fixed application-level salt so the same key always hashes to the
    same value (enabling verification without a per-row salt). The plaintext
    key is never stored.
    """
    raw = (key or "").strip()
    derived = hashlib.pbkdf2_hmac(
        "sha256", raw.encode("utf-8"), _INTEGRATION_KEY_SALT, _INTEGRATION_KEY_ITERATIONS
    )
    return (
        f"pbkdf2_sha256${_INTEGRATION_KEY_ITERATIONS}$"
        f"{base64.b64encode(_INTEGRATION_KEY_SALT).decode('ascii')}$"
        f"{base64.b64encode(derived).decode('ascii')}"
    )


def verify_integration_key_hash(candidate_key: str, stored_hash: str) -> bool:
    """Constant-time verification of an integration key against its stored salted hash."""
    expected = (stored_hash or "").strip()
    if not expected or not expected.startswith("pbkdf2_sha256$"):
        return False
    parts = expected.split("$")
    if len(parts) != 4:
        return False
    try:
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2])
        stored = base64.b64decode(parts[3])
    except (ValueError, base64.binascii.Error):
        return False
    if iterations <= 0 or not salt or not stored:
        return False
    derived = hashlib.pbkdf2_hmac(
        "sha256", (candidate_key or "").strip().encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(derived, stored)


def create_portal_sso_token(slug: str, *, ttl_sec: int = _PORTAL_SSO_TTL_SEC) -> str:
    """Mint an HMAC-SHA256 signed portal-sso token scoped strictly to ``slug``.

    Token format ``payload_b64.signature`` where payload is JSON
    ``{"slug", "type": "portal_sso", "exp"}``. Valid for ``ttl_sec`` seconds.
    """
    norm_slug = (slug or "").strip().lower()
    if not norm_slug:
        raise ValueError("Portal SSO slug cannot be empty.")
    exp = int(time.time()) + max(60, int(ttl_sec))
    raw_json = json.dumps(
        {"slug": norm_slug, "type": "portal_sso", "exp": exp},
        separators=(",", ":"),
        sort_keys=True,
    )
    payload_b64 = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii").rstrip("=")
    msg = b"vd_portal_sso:v1:" + payload_b64.encode("ascii")
    sig = hmac.new(_portal_signing_key(), msg, hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_portal_sso_token(token: str | None) -> dict[str, Any] | None:
    """Verify + decode a portal-sso token; returns ``{slug, exp}`` or None.

    Constant-time signature check, type + expiry enforcement, slug scope.
    """
    if not token or "." not in token:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    payload_b64, sig = parts
    if not payload_b64 or not sig:
        return None
    try:
        msg = b"vd_portal_sso:v1:" + payload_b64.encode("ascii")
        expected_sig = hmac.new(_portal_signing_key(), msg, hashlib.sha256).hexdigest()
    except UnicodeEncodeError:
        return None
    if not hmac.compare_digest(expected_sig, sig):
        return None
    padded = payload_b64 + ("=" * ((4 - len(payload_b64) % 4) % 4))
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("type") != "portal_sso":
        return None
    slug = data.get("slug")
    exp = data.get("exp")
    if not isinstance(slug, str) or not slug.strip():
        return None
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return None
    if float(exp) <= time.time():
        return None
    return {"slug": slug.strip().lower(), "exp": int(exp)}


def portal_login_rate_limited(client_ip: str) -> bool:
    """True when ``client_ip`` hit >= PORTAL_LOGIN_RATE_MAX_ATTEMPTS failures in window."""
    with _lock:
        q = _failed_portal_logins[client_ip]
        _prune(time.time(), q, PORTAL_LOGIN_RATE_WINDOW_SEC)
        return len(q) >= PORTAL_LOGIN_RATE_MAX_ATTEMPTS


def portal_login_lockout_remaining(client_ip: str) -> float:
    """Seconds until the portal login lockout expires (0 when not locked out)."""
    with _lock:
        q = _failed_portal_logins[client_ip]
        _prune(time.time(), q, PORTAL_LOGIN_RATE_WINDOW_SEC)
        if len(q) < PORTAL_LOGIN_RATE_MAX_ATTEMPTS:
            return 0.0
        return max(0.0, PORTAL_LOGIN_RATE_WINDOW_SEC - (time.time() - q[0]))


def record_portal_login_failure(client_ip: str) -> None:
    with _lock:
        q = _failed_portal_logins[client_ip]
        q.append(time.time())
        _prune(time.time(), q, PORTAL_LOGIN_RATE_WINDOW_SEC)


def reset_portal_login_failures(client_ip: str) -> None:
    with _lock:
        _failed_portal_logins.pop(client_ip, None)


# ---------------------------------------------------------------------------
# Generic fixed-window rate limiter (webhook burst limit)
# ---------------------------------------------------------------------------
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def rate_limited(key: str, max_hits: int, window_sec: float) -> tuple[bool, int]:
    """Record a hit for ``key``; return ``(limited, remaining_wait_sec)``."""
    with _lock:
        q = _rate_buckets[key]
        now = time.time()
        while q and (now - q[0]) > window_sec:
            q.popleft()
        if len(q) >= max_hits:
            return True, max(0, int(window_sec - (now - q[0])))
        q.append(now)
        return False, 0.0


# ---------------------------------------------------------------------------
# Websocket concurrency limiter (prevents API-credit draining)
# ---------------------------------------------------------------------------
_ws_lock = threading.Lock()
_ws_active_sessions: int = 0
_ws_active_per_user: dict[str, int] = defaultdict(int)


def ws_acquire_session(username: str) -> tuple[bool, str]:
    """Try to reserve a websocket slot for ``username``.

    Returns ``(ok, reason)`` where ``reason`` is ``""`` on success or a short
    human-readable denial message (per-user / global limit exceeded).
    """
    global _ws_active_sessions
    with _ws_lock:
        if _ws_active_sessions >= WS_MAX_GLOBAL_SESSIONS:
            return False, "server-wide voice session limit reached, try again shortly"
        if _ws_active_per_user[username] >= WS_MAX_PER_SESSION_SESSIONS:
            return False, "another voice session is already active for this account"
        _ws_active_sessions += 1
        _ws_active_per_user[username] += 1
        return True, ""


def ws_release_session(username: str) -> None:
    global _ws_active_sessions
    with _ws_lock:
        _ws_active_sessions = max(0, _ws_active_sessions - 1)
        _ws_active_per_user[username] = max(0, _ws_active_per_user[username] - 1)
        if _ws_active_per_user[username] == 0:
            _ws_active_per_user.pop(username, None)


# ---------------------------------------------------------------------------
# Public website voice widget — single-use tokens, per-IP rate limits, concurrency
# ---------------------------------------------------------------------------
# In-memory (short-lived) store so leaked/external tokens cannot be replayed
# or forged. Token = ``payload.signature`` where payload encodes
# ``nonce|ip|origin|issued_ts`` and signature is HMAC-SHA256 under
# SESSION_SECRET (falling back to a process-private key when unset).
_widget_token_lock = threading.Lock()
_widget_tokens: dict[str, dict[str, Any]] = {}
_widget_live_sessions = 0  # number of *live* /ws/widget-voice sessions
_widget_rate_buckets: dict[str, deque[float]] = defaultdict(deque)  # client_ip -> issue timestamps
_widget_chat_rate_buckets: dict[str, deque[float]] = defaultdict(deque)  # client_ip -> chat timestamps
_widget_chat_sessions: dict[str, dict[str, Any]] = {}  # chat_token -> short session history
# client_slug -> {reservation_id: {"seconds": int, "expires_at": float | None}}
_widget_voice_reservations: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
_widget_process_secret = secrets.token_bytes(32)  # used only when SESSION_SECRET is unset


def _widget_signing_key() -> bytes:
    s = get_session_secret()
    return s.encode("utf-8") if s else _widget_process_secret


def _widget_hmac(payload: str) -> str:
    return hmac.new(_widget_signing_key(), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def widget_max_concurrent() -> int:
    return WIDGET_MAX_CONCURRENT


def widget_record_session(client_ip: str) -> tuple[bool, str]:
    """Record a new widget session for ``client_ip`` (per-IP hourly + daily quota).

    Returns ``(ok, reason)``. On success the timestamp is recorded so subsequent
    calls within the same windows count against the quota.
    """
    now = time.time()
    with _widget_token_lock:
        q = _widget_rate_buckets[client_ip]
        while q and (now - q[0]) > WIDGET_RATE_WINDOW_DAY_SEC:
            q.popleft()
        hour_hits = sum(1 for t in q if (now - t) <= WIDGET_RATE_WINDOW_HOUR_SEC)
        day_hits = len(q)
        if hour_hits >= WIDGET_RATE_MAX_PER_HOUR:
            return False, "hourly"
        if day_hits >= WIDGET_RATE_MAX_PER_DAY:
            return False, "daily"
        q.append(now)
        return True, ""


def widget_issue_token(client_ip: str, origin: str, *, client_id: str | None = None) -> str:
    """Mint a single-use, HMAC-signed widget call token bound to (ip, origin[, client_id])."""
    ts = time.time()
    nonce = secrets.token_urlsafe(16)
    payload = f"{nonce}|{client_ip}|{origin}|{ts:.6f}"
    sig = _widget_hmac(payload)
    token = f"{payload}.{sig}"
    norm_client_id = (client_id or "").strip().lower() or None
    with _widget_token_lock:
        _widget_tokens[token] = {
            "ip": client_ip,
            "origin": origin,
            "ts": ts,
            "consumed": False,
            "client_id": norm_client_id,
        }
        # Bound memory: drop tokens older than their TTL.
        for stale in [t for t, e in _widget_tokens.items() if (ts - e["ts"]) > WIDGET_TOKEN_TTL_SEC * 2]:
            _widget_tokens.pop(stale, None)
    return token


def widget_token_client_id(token: str) -> str | None:
    """Return the ``client_id`` bound to an unconsumed/issued widget token, if any."""
    with _widget_token_lock:
        entry = _widget_tokens.get(token)
        return entry.get("client_id") if entry else None


def widget_revoke_token(token: str | None) -> None:
    """Remove an unissued/aborted widget token from the in-memory store."""
    if not token:
        return
    with _widget_token_lock:
        _widget_tokens.pop(token, None)


def _prune_voice_reservations_locked(norm_client_id: str, now: float) -> dict[str, dict[str, Any]]:
    """Drop expired token-stage voice reservations (caller holds ``_widget_token_lock``)."""
    entries = _widget_voice_reservations.get(norm_client_id)
    if not entries:
        return {}
    expired = [
        rid
        for rid, entry in entries.items()
        if entry.get("expires_at") is not None and float(entry["expires_at"]) <= now
    ]
    for rid in expired:
        entries.pop(rid, None)
    if not entries:
        _widget_voice_reservations.pop(norm_client_id, None)
        return {}
    return entries


def widget_in_flight_voice_seconds(
    client_id: str | None,
    *,
    exclude_id: str | None = None,
) -> int:
    """Return total active/pending reserved voice seconds for ``client_id``."""
    norm = (client_id or "").strip().lower()
    if not norm:
        return 0
    now = time.time()
    with _widget_token_lock:
        entries = _prune_voice_reservations_locked(norm, now)
        return sum(
            max(0, int(entry.get("seconds") or 0))
            for rid, entry in entries.items()
            if rid != exclude_id
        )


def widget_try_reserve_voice_seconds(
    client_id: str,
    reservation_id: str,
    *,
    used_seconds: int,
    limit_seconds: int,
    requested_seconds: int,
    ttl_sec: float | None = None,
) -> tuple[bool, int]:
    """Atomically reserve voice quota seconds for a pending token or live call.

    When ``limit_seconds <= 0`` (unlimited), grants ``requested_seconds`` and
    still records the reservation so mid-call quota updates stay accurate.
    When ``limit_seconds > 0``, computes
    ``remaining = limit_seconds - (used_seconds + other_in_flight_reserved)``;
    rejects with ``(False, 0)`` if ``remaining <= 0``, else grants and reserves
    ``min(requested_seconds, remaining)``.
    """
    norm = (client_id or "").strip().lower()
    rid = (reservation_id or "").strip()
    if not norm or not rid:
        return False, 0
    now = time.time()
    expires_at = (now + float(ttl_sec)) if ttl_sec is not None else None
    req_sec = max(1, int(requested_seconds))
    used = max(0, int(used_seconds))
    limit = max(0, int(limit_seconds))
    with _widget_token_lock:
        entries = _prune_voice_reservations_locked(norm, now)
        other_reserved = sum(
            max(0, int(entry.get("seconds") or 0))
            for key, entry in entries.items()
            if key != rid
        )
        if limit == 0:
            granted = req_sec
        else:
            remaining = limit - (used + other_reserved)
            if remaining <= 0:
                if norm in _widget_voice_reservations:
                    _widget_voice_reservations[norm].pop(rid, None)
                    if not _widget_voice_reservations[norm]:
                        _widget_voice_reservations.pop(norm, None)
                return False, 0
            granted = min(req_sec, remaining)
        _widget_voice_reservations[norm][rid] = {
            "seconds": granted,
            "expires_at": expires_at,
        }
        return True, granted


def widget_release_voice_reservation(client_id: str | None, reservation_id: str | None) -> None:
    """Release a pending or active voice quota reservation (idempotent)."""
    norm = (client_id or "").strip().lower()
    rid = (reservation_id or "").strip()
    if not norm or not rid:
        return
    with _widget_token_lock:
        entries = _widget_voice_reservations.get(norm)
        if not entries:
            return
        entries.pop(rid, None)
        if not entries:
            _widget_voice_reservations.pop(norm, None)


def widget_validate_token(token: str, *, client_ip: str, origin: str | None = None) -> tuple[bool, str]:
    """Verify + consume a widget token. Returns ``(ok, reason)``.

    Rejects malformed, unsigned, expired, IP-mismatched, or already-used
    tokens. Consume is atomic under the lock so a token works exactly once.
    The token's ``origin`` binding is checked by the caller (see
    :func:`app.widget.token_origin_binding_ok`) only when the websocket
    originated from an allowed embedding site.
    """
    if not token:
        return False, "missing token"
    parts = token.rsplit(".", 1)
    if len(parts) != 2:
        return False, "malformed token"
    payload, sig = parts
    expected = _widget_hmac(payload)
    if not hmac.compare_digest(expected, sig):
        return False, "invalid token signature"
    fields = payload.split("|")
    if len(fields) != 4:
        return False, "malformed token"
    _nonce, tok_ip, tok_origin, ts_s = fields
    try:
        ts = float(ts_s)
    except ValueError:
        return False, "invalid token timestamp"
    if (time.time() - ts) > WIDGET_TOKEN_TTL_SEC:
        return False, "token expired"
    # IP binding — enforce only when both sides carry a concrete value.
    if client_ip and client_ip != "unknown" and tok_ip and tok_ip != "unknown" and client_ip != tok_ip:
        return False, "token IP mismatch"
    # (``origin`` is reserved for future frameless-design enforcement; see
    # :func:`widget_token_origin` + :func:`widget.token_origin_binding_ok`.)
    del origin, tok_origin
    with _widget_token_lock:
        entry = _widget_tokens.get(token)
        if entry is None or entry["consumed"]:
            return False, "token already used"
        entry["consumed"] = True
    return True, ""


def widget_token_origin(token: str) -> str | None:
    """Return the embedding-site origin a widget token was issued for."""
    parts = (token or "").rsplit(".", 1)
    if len(parts) != 2:
        return None
    payload = parts[0]
    expected = _widget_hmac(payload)
    if not hmac.compare_digest(expected, parts[1]):
        return None
    fields = payload.split("|")
    if len(fields) != 4:
        return None
    return fields[2] or None


def widget_live_session_count() -> int:
    """How many public widget voice sessions are currently live."""
    with _widget_token_lock:
        return _widget_live_sessions


def widget_can_accept_live_session() -> bool:
    """True when there is spare capacity for another live widget call.

    Used as a *soft* pre-check at token-issue time (503 when full) and as the
    binding gate when a websocket session actually starts.
    """
    with _widget_token_lock:
        return _widget_live_sessions < WIDGET_MAX_CONCURRENT


def widget_acquire_session() -> bool:
    """Reserve one live-session slot; returns False when the cap is full."""
    global _widget_live_sessions
    with _widget_token_lock:
        if _widget_live_sessions >= WIDGET_MAX_CONCURRENT:
            return False
        _widget_live_sessions += 1
        return True


def widget_release_session() -> None:
    """Release a live-session slot (idempotent floor at zero)."""
    global _widget_live_sessions
    with _widget_token_lock:
        _widget_live_sessions = max(0, _widget_live_sessions - 1)


def _prune_widget_chat_sessions(now: float) -> None:
    """Drop expired chat sessions and cap total memory (caller holds lock)."""
    expired = [
        tok
        for tok, entry in _widget_chat_sessions.items()
        if (now - entry["created_ts"]) > WIDGET_CHAT_SESSION_TTL_SEC
        or (now - entry["updated_ts"]) > WIDGET_CHAT_SESSION_TTL_SEC
    ]
    for tok in expired:
        _widget_chat_sessions.pop(tok, None)
    overflow = len(_widget_chat_sessions) - WIDGET_CHAT_MAX_SESSIONS
    if overflow > 0:
        oldest = sorted(
            _widget_chat_sessions.items(), key=lambda kv: kv[1]["updated_ts"]
        )[:overflow]
        for tok, _ in oldest:
            _widget_chat_sessions.pop(tok, None)


def widget_record_chat_message(client_ip: str) -> tuple[bool, int]:
    """Record one public widget chat message (per-IP rolling hourly cap).

    Returns ``(ok, retry_after_sec)``. Default cap is 20 messages/hour/IP.
    """
    now = time.time()
    with _widget_token_lock:
        q = _widget_chat_rate_buckets[client_ip]
        while q and (now - q[0]) > WIDGET_CHAT_RATE_WINDOW_HOUR_SEC:
            q.popleft()
        if len(q) >= WIDGET_CHAT_RATE_MAX_PER_HOUR:
            retry_after = max(1, int(WIDGET_CHAT_RATE_WINDOW_HOUR_SEC - (now - q[0])))
            return False, retry_after
        q.append(now)
        return True, 0


def widget_create_chat_session(
    *,
    client_ip: str,
    origin: str,
    niche: str,
    language: str,
    call_id: str | None = None,
    client_id: str | None = None,
) -> str:
    """Mint a signed widget chat session token bound to (ip, origin[, client_id])."""
    now = time.time()
    nonce = secrets.token_urlsafe(16)
    payload = f"chat|{nonce}|{client_ip}|{origin}|{now:.6f}"
    sig = _widget_hmac(payload)
    token = f"{payload}.{sig}"
    norm_client_id = (client_id or "").strip().lower() or None
    with _widget_token_lock:
        _prune_widget_chat_sessions(now)
        _widget_chat_sessions[token] = {
            "ip": client_ip,
            "origin": origin,
            "niche": niche,
            "language": language,
            "call_id": call_id,
            "client_id": norm_client_id,
            "history": [],
            "created_ts": now,
            "updated_ts": now,
        }
    return token


def widget_get_chat_session(
    token: str,
    *,
    client_ip: str,
    origin: str,
) -> tuple[dict[str, Any] | None, str]:
    """Validate a widget chat session token and return a snapshot of its state.

    Rejects forged, malformed, cross-type (e.g. voice tokens), expired,
    IP-mismatched, origin-mismatched, or unknown session tokens.
    """
    if not token:
        return None, "missing chat token"
    parts = token.rsplit(".", 1)
    if len(parts) != 2:
        return None, "malformed chat token"
    payload, sig = parts
    expected = _widget_hmac(payload)
    if not hmac.compare_digest(expected, sig):
        return None, "invalid chat token signature"
    fields = payload.split("|")
    if len(fields) != 5 or fields[0] != "chat":
        return None, "malformed chat token"
    _, _nonce, tok_ip, tok_origin, ts_s = fields
    try:
        issued_ts = float(ts_s)
    except ValueError:
        return None, "invalid chat token timestamp"
    now = time.time()
    if (now - issued_ts) > WIDGET_CHAT_SESSION_TTL_SEC:
        with _widget_token_lock:
            _widget_chat_sessions.pop(token, None)
        return None, "chat session expired"
    if client_ip and client_ip != "unknown" and tok_ip and tok_ip != "unknown" and client_ip != tok_ip:
        return None, "chat token IP mismatch"
    if (
        not tok_origin
        or not origin
        or tok_origin.strip().rstrip("/").lower() != origin.strip().rstrip("/").lower()
    ):
        return None, "chat token origin mismatch"
    with _widget_token_lock:
        _prune_widget_chat_sessions(now)
        entry = _widget_chat_sessions.get(token)
        if entry is None:
            return None, "chat session expired"
        return (
            {
                "niche": entry["niche"],
                "language": entry["language"],
                "call_id": entry["call_id"],
                "client_id": entry.get("client_id"),
                "history": [dict(t) for t in entry["history"]],
            },
            "",
        )


def widget_append_chat_turn(
    token: str,
    *,
    user_text: str,
    assistant_text: str,
    niche: str | None = None,
    language: str | None = None,
    call_id: str | None = None,
) -> None:
    """Append a user/assistant exchange to a chat session, capped to recent turns."""
    with _widget_token_lock:
        entry = _widget_chat_sessions.get(token)
        if entry is None:
            return
        entry["updated_ts"] = time.time()
        if niche is not None:
            entry["niche"] = niche
        if language is not None:
            entry["language"] = language
        if call_id is not None:
            entry["call_id"] = call_id
        history: list[dict[str, str]] = entry["history"]
        u = (user_text or "").strip()
        a = (assistant_text or "").strip()
        if u:
            history.append({"role": "user", "content": u})
        if a:
            history.append({"role": "assistant", "content": a})
        max_turns = max(2, int(WIDGET_CHAT_MAX_HISTORY_TURNS))
        if len(history) > max_turns:
            history = history[-max_turns:]
        while history and history[0].get("role") != "user":
            history.pop(0)
        entry["history"] = history


def _reset_for_widget_tests() -> None:
    global _widget_live_sessions
    with _widget_token_lock:
        _widget_tokens.clear()
        _widget_rate_buckets.clear()
        _widget_chat_rate_buckets.clear()
        _widget_chat_sessions.clear()
        _widget_voice_reservations.clear()
        _widget_live_sessions = 0
    with _lock:
        _failed_portal_logins.clear()


async def verify_turnstile(token: str, client_ip: str | None = None, secret: str | None = None) -> tuple[bool, str]:
    """Verify a Cloudflare Turnstile token server-side without blocking the event loop.

    Fails closed (``(False, reason)``) when no secret is configured, the token
    is empty, the network check is unreachable, or Cloudflare reports it
    invalid. When ``client_ip`` is given, ``hostname`` is not — IP-based
    scoring is preferred.
    """
    secret = (secret or os.environ.get("TURNSTILE_SECRET_KEY") or "").strip()
    token = (token or "").strip()
    if not secret:
        return False, "turnstile not configured"
    if not token:
        return False, "missing turnstile token"
    try:
        import httpx

        data = {"secret": secret, "response": token}
        if client_ip:
            data["remoteip"] = client_ip
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data=data,
            )
        if resp.status_code != 200:
            return False, "turnstile verification unavailable"
        body = resp.json()
        if not body.get("success"):
            return False, "turnstile token rejected"
        return True, ""
    except Exception as exc:  # network / JSON failure — fail closed
        return False, f"turnstile verification failed: {exc}"


# ---------------------------------------------------------------------------
# CORS / allowed origins
# ---------------------------------------------------------------------------
def allowed_origins() -> set[str]:
    """Normalized CORS origins from ``ALLOWED_ORIGINS`` (comma-separated).

    Defaults to the empty set, meaning *same-origin only* (enforced at
    request time by comparing against the incoming ``Host`` header).
    """
    raw = os.environ.get("ALLOWED_ORIGINS", "").strip()
    if not raw:
        return set()
    return {o.strip().rstrip("/") for o in raw.split(",") if o.strip()}


# ---------------------------------------------------------------------------
# Outgoing-webhook SSRF guard
# ---------------------------------------------------------------------------
def _is_disallowed_address(ip: str) -> bool:
    """Loopback, private, link-local/cloud-metadata, and other non-public IPs."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unparseable => treat as hostile
    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _host_is_bare_ip(hostname: str) -> bool:
    """True when the hostname is a literal IP address (no DNS lookup needed)."""
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _resolve_host_safely(hostname: str) -> tuple[bool, str]:
    """Resolve ``hostname`` to public addresses only; DNS-rebinding-safe.

    Returns ``(ok, reason)``.
    """
    bare = hostname.lower().strip(".")
    if _host_is_bare_ip(bare):
        if _is_disallowed_address(bare):
            return False, f"webhook host '{bare}' resolves to a disallowed (internal) address"
        return True, ""
    # Hostname may not be a private/localhost name directly.
    if (
        bare in {"localhost"}
        or bare.endswith(".localhost")
        or bare.endswith(".local")
        or bare.endswith(".internal")
    ):
        return False, "webhook host must not be a localhost / private hostname"
    try:
        infos = socket.getaddrinfo(bare, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"cannot resolve webhook host '{bare}': {exc}"
    for info in infos:
        if _is_disallowed_address(info[4][0]):
            return False, f"webhook host '{bare}' resolves to a disallowed (internal) address"
    return True, ""


def _parsed_receiver_url(raw: str) -> tuple[bool, str]:
    """Return ``(is_built_in_receiver, host)`` for a URL's receiver path."""
    parsed = urlparse(raw.strip())
    is_receiver = parsed.path.rstrip("/") == BUILTIN_RECEIVER_PATH
    return is_receiver, (parsed.hostname or "").lower()


def is_internal_receiver_url(url: str, *, request_origin: str | None = None) -> bool:
    """True when ``url`` targets the built-in local test receiver in internal mode.

    Such URLs are delivered *in-process* (no server-side HTTP call to an
    arbitrary localhost target). They match when the path is
    ``/api/webhook/test-receiver`` and either:
      - the host is loopback/localhost/127.0.0.1/::1, OR
      - internal mode is enabled and the URL's origin equals the server's own
        origin (an ``ALLOWED_ORIGINS`` entry, or the current request origin —
        a Railway-style public domain that routes back to this service).
    """
    if not WEBHOOK_INTERNAL_MODE:
        return False
    is_receiver, host = _parsed_receiver_url(url)
    if not is_receiver:
        return False
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        return True
    parsed = urlparse(url.strip())
    origin = f"{parsed.scheme}://{host}:{parsed.port}" if parsed.port else f"{parsed.scheme}://{host}"
    if origin.rstrip("/") in {o.rstrip("/") for o in allowed_origins()}:
        return True
    return bool(request_origin) and origin.rstrip("/") == request_origin.rstrip("/")


def validate_public_http_url(url: str, *, label: str = "url") -> tuple[bool, str]:
    """Strictly validate an external ``http://`` or ``https://`` URL against SSRF.

    Blocks non-http(s) schemes, embedded credentials, invalid ports, loopback,
    private, link-local, cloud-metadata, reserved, multicast, and unspecified
    addresses (with zero internal-receiver exception).
    """
    raw = (url or "").strip()
    if not raw:
        return False, f"{label} cannot be empty"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return False, f"{label} contains disallowed control characters"
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"}:
        return False, f"{label} must use http:// or https://"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, f"{label} must not contain credentials"
    hostname = parsed.hostname or ""
    if not hostname:
        return False, f"{label} is missing a host"
    try:
        port = parsed.port
    except ValueError:
        return False, f"{label} port is invalid"
    if port is not None and not (1 <= port <= 65535):
        return False, f"{label} port is invalid"
    return _resolve_host_safely(hostname)


def validate_outbound_webhook_url(url: str, *, request_origin: str | None = None) -> tuple[bool, str]:
    """Validate a user-supplied outgoing webhook URL (scheme + SSRF checks).

    Returns ``(ok, reason)``. Used before *saving* a webhook URL and again at
    delivery time.

    * Non-``http``/``https`` schemes are rejected.
    * Loopback / private / link-local / cloud-metadata / redirect-to-internal
      targets are rejected (SSRF guard, checklist #21).
    * The built-in internal test receiver is the one sanctioned exception:
      it is allowed when internal mode is on and is always delivered
      in-process, never via a server-side HTTP call to arbitrary localhost.
    """
    raw = (url or "").strip()
    if not raw:
        return True, ""  # empty = not configured, that's fine
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"}:
        return False, "webhook_url must use http:// or https://"
    hostname = parsed.hostname or ""
    if not hostname:
        return False, "webhook_url is missing a host"
    try:
        port = parsed.port
    except ValueError:
        return False, "webhook_url port is invalid"
    if port is not None and not (1 <= port <= 65535):
        return False, "webhook_url port is invalid"

    # Sanctioned internal test-receiver exception (delivered in-process).
    if is_internal_receiver_url(raw, request_origin=request_origin):
        return True, ""

    ok, reason = validate_public_http_url(raw, label="webhook_url")
    if not ok:
        return False, reason
    return True, ""


__all__ = [
    "BUILTIN_RECEIVER_PATH",
    "LOGIN_RATE_MAX_ATTEMPTS",
    "LOGIN_RATE_WINDOW_SEC",
    "MAX_REQUEST_BODY_BYTES",
    "PORTAL_LOGIN_RATE_MAX_ATTEMPTS",
    "PORTAL_LOGIN_RATE_WINDOW_SEC",
    "PORTAL_SESSION_COOKIE_NAME",
    "PORTAL_SESSION_MAX_AGE_SEC",
    "SARVAM_LEAD_RATE_MAX_ATTEMPTS",
    "SARVAM_LEAD_RATE_WINDOW_SEC",
    "SESSION_COOKIE_NAME",
    "SESSION_COOKIE_MAX_AGE",
    "TEST_RECEIVER_MAX_BODY_BYTES",
    "TEST_RECEIVER_MAX_PREVIEW_CHARS",
    "TEST_RECEIVER_RATE_MAX_ATTEMPTS",
    "TEST_RECEIVER_RATE_WINDOW_SEC",
    "WEBHOOK_INTERNAL_MODE",
    "WS_MAX_GLOBAL_SESSIONS",
    "WS_MAX_PER_SESSION_SESSIONS",
    "allowed_origins",
    "create_portal_session_cookie",
    "destroy_session",
    "extract_client_ip",
    "generate_portal_pin",
    "get_admin_password",
    "get_admin_username",
    "get_session_row",
    "get_session_secret",
    "hash_password",
    "hash_portal_pin",
    "is_internal_receiver_url",
    "is_valid_portal_pin",
    "login_rate_limited",
    "login_rate_lockout_remaining",
    "new_session",
    "portal_login_lockout_remaining",
    "portal_login_rate_limited",
    "rate_limited",
    "record_login_failure",
    "record_portal_login_failure",
    "reset_login_failures",
    "reset_portal_login_failures",
    "session_secret_configured",
    "trusted_proxy_hops",
    "validate_outbound_webhook_url",
    "validate_public_http_url",
    "verify_admin_password",
    "verify_portal_pin",
    "verify_portal_session_cookie",
    "verify_turnstile",
    "ws_acquire_session",
    "ws_release_session",
    "WIDGET_CHAT_MAX_HISTORY_TURNS",
    "WIDGET_CHAT_RATE_MAX_PER_HOUR",
    "widget_acquire_session",
    "widget_append_chat_turn",
    "widget_can_accept_live_session",
    "widget_create_chat_session",
    "widget_get_chat_session",
    "widget_in_flight_voice_seconds",
    "widget_issue_token",
    "widget_live_session_count",
    "widget_max_concurrent",
    "widget_record_chat_message",
    "widget_record_session",
    "widget_release_session",
    "widget_release_voice_reservation",
    "widget_revoke_token",
    "widget_token_client_id",
    "widget_try_reserve_voice_seconds",
    "widget_validate_token",
]
