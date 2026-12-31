"""FastAPI application for the Hinglish AI Voice Calling Agent.

Endpoints
---------
``GET  /``           — serves the Client SaaS Dashboard (``static/index.html``).
``GET  /dev``        — serves the developer debug console (``static/dev.html``).
``GET  /widget``     — serves the embeddable AI call widget (``static/widget.html``).
``GET  /health``     — system status + which API keys are configured
                       (booleans only; raw keys are never exposed).
``GET  /api/niches`` — list of available business niches and default greetings.
``POST /api/webhooks/sarvam-lead`` — clean inbound endpoint so the Sarvam Cloud
                       Voice Agent can push real phone-call leads straight into
                       the SQLite database without touching the /ws/voice pipeline.
``POST /test-chat``  — text-only test of the Hinglish LLM prompt + lead-JSON
                       extraction (zero voice-API cost while tuning prompts).
``WS   /ws/voice``   — real-time voice streaming scaffold, ready for the
                       browser mic now and the Plivo 8 kHz telephony stream
                       in Prompt 2.

Run
---
    uvicorn app.main:app --reload --port 8000

Then open http://localhost:8000/ in the browser. In the cloud, point the
browser at your deployed host — all frontend fetches use relative paths and
the WebSocket picks ``ws://``/``wss://`` from the current host, so no hardcoding.
"""

from __future__ import annotations

import csv
import hmac
import io
import json
import math
import os
import sys
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Literal

import pipecat
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from loguru import logger
from pydantic import BaseModel, Field

from app import db, security, widget
from app.agent.niches import (
    DEFAULT_LANGUAGE,
    DEFAULT_NICHE_ID,
    get_niche,
    list_niches,
    normalize_language,
    resolve_business_name,
)
from app.agent.pipeline import start_voice_session, stop_voice_session
from app.agent.prompt import SAVE_LEAD_PARAMETERS, build_system_prompt
from app.config import BULBUL_V4_FLASH_SPEAKERS, get_settings
from app.webhooks.lead_sync import (
    compute_signature,
    deliver_lead_webhook,
    register_inprocess_receiver_handler,
    resolve_webhook_config,
    resolve_webhook_url,
    schedule_lead_webhook,
    send_test_webhook,
)

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
_WEBHOOK_RECEIVER_LOGS: deque[dict[str, Any]] = deque(maxlen=10)


def _receiver_log_entry(
    payload: Any,
    *,
    body_bytes: bytes,
    provided_signature: str,
    secret: str,
    content_type: str,
) -> dict[str, Any]:
    """Build + record one built-in test-receiver log entry (shared helper)."""
    sig_valid: bool | None = None
    if secret and provided_signature:
        expected = compute_signature(body_bytes, secret)
        sig_valid = hmac.compare_digest(expected, provided_signature)
    entry: dict[str, Any] = {
        "received_at": db.utc_now_iso(),
        "signature_present": bool(provided_signature),
        "signature_valid": sig_valid,
        "content_type": content_type,
        "payload": payload,
    }
    _WEBHOOK_RECEIVER_LOGS.appendleft(entry)
    return entry


def _inprocess_receiver(
    body_bytes: bytes,
    payload: dict[str, Any],
    secret: str,
    url: str,
) -> dict[str, Any]:
    """SSRF-safe in-process delivery to the built-in test receiver.

    The signed body bytes are verified against the shared HMAC secret and
    logged exactly like an HTTP hit to ``POST /api/webhook/test-receiver`` —
    but with *zero* server-side HTTP call (checklist #21 exception path).
    """
    provided_signature = compute_signature(body_bytes, secret) if secret else ""
    entry = _receiver_log_entry(
        payload,
        body_bytes=body_bytes,
        provided_signature=provided_signature,
        secret=secret,
        content_type="application/json",
    )
    logger.info(
        "In-process test receiver logged event={} lead_id={} sig_present={} sig_valid={}",
        payload.get("event") if isinstance(payload, dict) else None,
        payload.get("lead_id") if isinstance(payload, dict) else None,
        entry["signature_present"],
        entry["signature_valid"],
    )
    return {
        "sent": True,
        "status_code": 200,
        "response": json.dumps({"received": True, "ok": True, "in_process": True}),
        "error": None,
        "attempts": 1,
        "latency_ms": 0.0,
    }


register_inprocess_receiver_handler(_inprocess_receiver)


# ---------------------------------------------------------------------------
# App (with lifespan for clean startup/shutdown logging)
# ---------------------------------------------------------------------------
@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    s = get_settings()
    db_path = db.init_db()
    webhook_url = resolve_webhook_url()
    logger.info("Hinglish Voice Agent booting — business={} db={}", s.business_name, db_path)
    logger.info(
        "Keys configured: sarvam={} gemini={} openai={} deepgram={} crm={}",
        s.sarvam_configured,
        s.gemini_configured,
        s.openai_configured,
        s.deepgram_configured,
        bool(webhook_url),
    )
    if not security.get_admin_password():
        logger.warning(
            "ADMIN_PASSWORD is not set — dashboard login is fail-closed (all logins rejected)."
        )
    if not security.session_secret_configured():
        logger.warning(
            "SESSION_SECRET is not set — session tokens are hashed with plain SHA-256. "
            "Set SESSION_SECRET to key the hash (HMAC-SHA256) so a leaked database "
            "cannot be replayed into live sessions."
        )
    db.purge_expired_sessions()
    yield


_DEBUG = os.environ.get("DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}

app = FastAPI(
    title="Multi-Niche Hinglish AI Voice Agent",
    version="0.2.0",
    description="Self-hosted multi-niche Hinglish voice-calling agent (Pipecat).",
    lifespan=_lifespan,
    docs_url="/docs" if _DEBUG else None,
    redoc_url="/redoc" if _DEBUG else None,
    openapi_url="/openapi.json" if _DEBUG else None,
)

# ---------------------------------------------------------------------------
# CORS — restrict to same-origin by default; allow ONLY explicit origins.
# Never allow_origins=["*"] with credentials (the dashboard sends cookies).
# ---------------------------------------------------------------------------
_cors_origins = security.allowed_origins()
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=sorted(_cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )


# ---------------------------------------------------------------------------
# HTTP security headers + request-body size cap (middleware, runs per request)
# ---------------------------------------------------------------------------
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' ws: wss:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
}


def _widget_frame_allowed_origins() -> list[str]:
    """Parse ``WIDGET_ALLOWED_ORIGINS`` live from ``os.getenv``.

    Splits on commas, strips whitespace and trailing slashes, ignores empty
    entries (and bare ``*`` wildcards), and deduplicates while preserving
    order.
    """
    raw = os.getenv("WIDGET_ALLOWED_ORIGINS", "")
    origins: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        origin = part.strip().rstrip("/")
        if not origin or origin == "*" or origin in seen:
            continue
        seen.add(origin)
        origins.append(origin)
    return origins


def _widget_frame_csp(allowed_origins: list[str] | set[str]) -> str:
    """CSP for the public ``/widget-frame`` document.

    The frame may only be opened by the allowed embedding sites: the
    ``frame-ancestors`` directive is built from normalized
    ``WIDGET_ALLOWED_ORIGINS`` plus ``'self'`` using bare (unquoted) origin
    URLs per CSP3 — wrapping an origin in single quotes makes browsers ignore
    it and fall back to ``'self'``. Never emits ``*``. Keeps
    ``https://challenges.cloudflare.com`` allowed for Turnstile and ``wss:`` /
    ``https:`` allowed in ``connect-src``.
    """
    ordered = (
        allowed_origins if isinstance(allowed_origins, list) else sorted(allowed_origins)
    )
    cleaned = [
        cleaned_o
        for o in ordered
        if (cleaned_o := o.strip().rstrip("/")) and cleaned_o != "*"
    ]
    ancestors = ["'self'"] + cleaned
    cf = "https://challenges.cloudflare.com"
    return (
        "default-src 'self'; "
        f"script-src 'self' 'unsafe-inline' {cf}; "
        "style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data: {cf}; "
        f"connect-src 'self' wss: https: {cf}; "
        f"frame-src 'self' {cf}; "
        f"frame-ancestors {' '.join(ancestors)}; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )


_WIDGET_CORS_PATHS = {"/api/widget/token", "/api/widget/chat", "/api/widget/config"}
_WIDGET_PUBLIC_PATHS = {"/widget.js", "/widget-frame"} | _WIDGET_CORS_PATHS


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    path = request.url.path
    allowed_origins = widget.widget_allowed_origins()
    req_origin = (request.headers.get("origin") or "").strip().rstrip("/")
    widget_origin_ok = bool(req_origin) and req_origin in {o.rstrip("/") for o in allowed_origins}

    # Public widget surfaces: the customer's website (an allowed origin) reaches
    # /api/widget/* + /widget.js cross-origin, so echo that exact origin (never
    # *) and answer preflights for the JSON endpoints.
    if path in _WIDGET_PUBLIC_PATHS:
        # Answer widget-origin preflights *here* (before the inner
        # CORSMiddleware, which does not know the widget origins) so the
        # customer site's cross-origin POST /api/widget/token is allowed.
        if request.method == "OPTIONS" and path in _WIDGET_CORS_PATHS:
            if not widget_origin_ok:
                return JSONResponse(status_code=403, content={"ok": False, "error": "origin not allowed"})
            response = JSONResponse(status_code=204, content={})
        else:
            response = await call_next(request)
        if widget_origin_ok:
            response.headers["Access-Control-Allow-Origin"] = req_origin
            response.headers["Vary"] = "Origin"
            if path in _WIDGET_CORS_PATHS:
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
                response.headers["Access-Control-Allow-Headers"] = "Content-Type"
                response.headers["Access-Control-Max-Age"] = "600"
        # /widget-frame is the only document that may be framed — and only by
        # the allowed embedding sites (dynamic frame-ancestors, never *).
        # X-Frame-Options is deliberately NOT set here; modern browsers honour
        # the CSP frame-ancestors, and a static X-Frame-Options: DENY would
        # break the legitimate embed.
        if path == "/widget-frame":
            # Never set X-Frame-Options on /widget-frame and never overwrite a
            # Content-Security-Policy header already built by the route handler.
            # Set the dynamic frame-ancestors CSP only as a fallback if absent.
            if "x-frame-options" in response.headers:
                del response.headers["x-frame-options"]
            if "content-security-policy" not in response.headers:
                response.headers["Content-Security-Policy"] = _widget_frame_csp(
                    _widget_frame_allowed_origins()
                )
            for header, value in _SECURITY_HEADERS.items():
                if header in ("X-Frame-Options", "Content-Security-Policy"):
                    continue  # allow framing via the dynamic CSP above
                if header not in response.headers:
                    response.headers[header] = value
        else:  # /widget.js + /api/widget/* are not frame targets; keep DENY.
            for header, value in _SECURITY_HEADERS.items():
                if header not in response.headers:
                    response.headers[header] = value
        return response

    response = await call_next(request)
    for header, value in _SECURITY_HEADERS.items():
        if header not in response.headers:
            response.headers[header] = value
    return response


# ---------------------------------------------------------------------------
# CSRF protection: state-changing requests from a *different* origin are
# rejected (cookie is SameSite=Lax, this is defense-in-depth).
# ---------------------------------------------------------------------------
def _server_origin(request: Request) -> str:
    """This request's effective origin, honoring the HTTPS proxy header."""
    host = (request.headers.get("host") or "").strip()
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").strip().lower()
    scheme = "https" if forwarded_proto == "https" else request.url.scheme
    return f"{scheme}://{host}".rstrip("/")


def _request_is_http_secure(request: Request) -> bool:
    """True when the request arrived over TLS (direct or via proxy)."""
    if request.url.scheme == "https":
        return True
    return (request.headers.get("x-forwarded-proto") or "").strip().lower() == "https"


def _cross_origin_blocked(request: Request) -> bool:
    """CSRF defense-in-depth (on top of ``SameSite=Lax`` cookies).

    A state-changing request carrying an ``Origin`` header that is neither the
    server's own origin nor an entry in ``ALLOWED_ORIGINS`` is blocked with
    403. Requests without an ``Origin`` header (server-to-server callers such
    as Sarvam's webhook POST, curl, or same-site form posts) are unaffected.
    """
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if not origin:
        return False
    if origin == _server_origin(request):
        return False
    return origin not in _cors_origins


# ---------------------------------------------------------------------------
# Public health (minimal on purpose — no version/config/secret-presence data)
# ---------------------------------------------------------------------------
@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness probe: returns *only* ``{"status": "ok"}`` so unauthenticated
    clients learn nothing about the runtime (CWE-200 hardening).
    """
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Auth & session management
# ---------------------------------------------------------------------------
SESSION_COOKIE = security.SESSION_COOKIE_NAME


async def _ws_reject_close(websocket: WebSocket, reason: str) -> None:
    """Send a short JSON error then close with 1008 (policy violation).

    Called *after* ``accept()`` — Starlette auto-closes with 1011 if the
    handler simply returns, so an explicit 1008 close is the only way to
    signal "policy violation" to the client (hijack-attack protection, #26).
    """
    try:
        await websocket.send_json({"type": "error", "message": reason, "code": 1008})
    except Exception:
        pass
    try:
        await websocket.close(code=1008, reason=reason[:120])
    except Exception:
        pass


def _client_ip(request: Request) -> str:
    """Best-effort client IP, honoring a single trusted proxy hop."""
    fwd = (request.headers.get("x-forwarded-for") or "").strip()
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _cookie_secure(request: Request) -> bool:
    return _request_is_http_secure(request)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=512)
    remember: bool = False


class _SessionUser:
    __slots__ = ("username",)

    def __init__(self, username: str) -> None:
        self.username = username


def _session_user(request: Request) -> _SessionUser | None:
    token = request.cookies.get(SESSION_COOKIE)
    row = security.get_session_row(token)
    if row:
        return _SessionUser(str(row.get("username") or security.get_admin_username()))
    return None


def _require_session(request: Request) -> _SessionUser:
    """Deny-by-default guard for the REST dashboard API."""
    user = _session_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user




@app.get("/login", response_model=None, include_in_schema=False)
async def login_page(request: Request) -> FileResponse | RedirectResponse:
    if _session_user(request) is not None:
        return RedirectResponse(url="/", status_code=302)
    return FileResponse(_STATIC_DIR / "login.html")


@app.post("/api/auth/login")
async def api_login(req: LoginRequest, request: Request) -> JSONResponse:
    client_ip = _client_ip(request)
    if _cross_origin_blocked(request):
        return JSONResponse(status_code=403, content={"ok": False, "error": "Cross-origin request blocked"})
    if security.login_rate_limited(client_ip):
        wait = max(5, int(security.login_rate_lockout_remaining(client_ip)))
        return JSONResponse(
            status_code=429,
            content={"ok": False, "error": f"Too many failed attempts. Try again in about {wait}s."},
        )
    expected_user = security.get_admin_username()
    if not (
        req.username.strip() and req.username.strip().encode("utf-8")
        and hmac.compare_digest(
            req.username.strip().encode("utf-8"), expected_user.encode("utf-8")
        )
    ):
        security.record_login_failure(client_ip)
        return JSONResponse(status_code=401, content={"ok": False, "error": "Invalid username or password"})
    if not security.verify_admin_password(req.password):
        security.record_login_failure(client_ip)
        return JSONResponse(status_code=401, content={"ok": False, "error": "Invalid username or password"})

    security.reset_login_failures(client_ip)
    token, expires_at = security.new_session(expected_user, remember=req.remember)
    response = JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "message": "Logged in",
            "expires_at": expires_at.isoformat(),
            "remembered": req.remember,
        },
    )
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=int((expires_at - datetime.now(timezone.utc)).total_seconds()),
        httponly=True,
        samesite="lax",
        secure=_cookie_secure(request),
        path="/",
    )
    return response


@app.post("/api/auth/logout")
async def api_logout(request: Request) -> JSONResponse:
    user = _session_user(request)
    token = request.cookies.get(SESSION_COOKIE)
    if user is not None:
        security.destroy_session(token)
    response = JSONResponse(status_code=200, content={"ok": True, "message": "Logged out"})
    response.delete_cookie(SESSION_COOKIE, path="/", samesite="lax", secure=_cookie_secure(request))
    return response


@app.get("/api/system/status")
async def api_system_status(request: Request) -> JSONResponse:
    """Auth-protected detailed status for the dashboard 'Voice Ready' pill."""
    _require_session(request)
    s = get_settings()
    return JSONResponse(
        {
            "status": "ok",
            "business_name": s.business_name,
            "python": sys.version.split()[0],
            "pipecat": pipecat.version(),
            "llm_provider": s.llm_provider,
            "stt_provider": s.stt_provider,
            "tts_model": s.tts_model,
            "tts_speaker": s.sarvam_tts_speaker,
            "tts_pace": s.sarvam_tts_pace,
            "audio_sample_rate": s.audio_sample_rate,
            "keys": {
                "sarvam": s.sarvam_configured,
                "gemini": s.gemini_configured,
                "openai": s.openai_configured,
                "deepgram": s.deepgram_configured,
            },
            "voice_ready": bool(s.stt_key_available and s.sarvam_configured and s.llm_key_available),
            "text_test_ready": bool(s.llm_key_available),
            "crm_webhook_configured": bool(resolve_webhook_url()),
        }
    )


# ---------------------------------------------------------------------------
# Niches registry
# ---------------------------------------------------------------------------
@app.get("/api/niches")
async def api_niches(request: Request) -> list[dict[str, Any]]:
    """Return all ready-to-demo business niches for the live switcher."""
    _require_session(request)
    return list_niches()


# ---------------------------------------------------------------------------
# Text chat test (zero voice-API cost)
# ---------------------------------------------------------------------------
class HistoryTurn(BaseModel):
    """Strict per-turn shape for the optional chat history (checklist #14)."""

    role: str = Field(min_length=1, max_length=16)
    content: str = Field(default="", max_length=4000)

    def normalized(self) -> dict[str, str]:
        """Collapse any 'model'/'assistant' role to ``assistant``; else ``user``."""
        role = "assistant" if self.role.strip().lower() in {"assistant", "model"} else "user"
        return {"role": role, "content": self.content}


class TestChatRequest(BaseModel):
    """Strict request schema — every field length-capped (checklist #14)."""

    message: str = Field(
        description="Caller utterance, in Hinglish/English.",
        min_length=1,
        max_length=4000,
    )
    history: list[HistoryTurn] = Field(
        default_factory=list,
        max_length=50,
        description="Optional prior turns as {'role':'user'|'assistant','content':...}.",
    )
    provider: str | None = Field(
        default=None,
        max_length=16,
        pattern="^(gemini|openai)$",
        description="Override LLM provider for this test ('gemini'|'openai'). Defaults to config.",
    )
    niche: str | None = Field(
        default=DEFAULT_NICHE_ID,
        max_length=64,
        description="Business niche id (default: 'skin_hair').",
    )
    business_name: str | None = Field(
        default=None,
        max_length=200,
        description="Optional live demo override for the active business name.",
    )
    language: str | None = Field(
        default=DEFAULT_LANGUAGE,
        max_length=16,
        description="Conversation language code ('hi-IN', 'mr-IN', or 'en-IN').",
    )
    call_id: str | None = Field(
        default=None,
        max_length=64,
        description="Optional existing text call ID to continue logging turns into.",
    )

    def history_as_dicts(self) -> list[dict[str, str]]:
        return [t.normalized() for t in self.history]


def _save_lead_tool_schema_openai(niche_id: str, business_name: str) -> dict[str, Any]:
    """OpenAI function-tool schema for `save_lead`."""
    niche = get_niche(niche_id)
    return {
        "type": "function",
        "function": {
            "name": "save_lead",
            "description": (
                f"Capture the caller's {niche['label']} lead for {business_name} once "
                "enough details are known (ideally name + requirement + preferred_slot). "
                "Do not invent a phone number."
            ),
            "parameters": SAVE_LEAD_PARAMETERS,
        },
    }


async def _test_chat_gemini(
    s,
    user_text: str,
    history: list[dict[str, str]],
    *,
    niche_id: str = DEFAULT_NICHE_ID,
    business_name: str | None = None,
    language: str = DEFAULT_LANGUAGE,
) -> dict[str, Any]:
    """Call Gemini (text-only) with the dynamic system prompt + save_lead tool."""
    from google import genai
    from google.genai import types

    resolved_niche = get_niche(niche_id)["id"]
    resolved_business = resolve_business_name(resolved_niche, business_name)
    resolved_language = normalize_language(language)
    client = genai.Client(api_key=s.gemini_api_key)
    decl = types.FunctionDeclaration(
        name="save_lead",
        description=(
            f"Capture the caller's lead for {resolved_business} ({resolved_niche}) "
            "with all JSON values in clean English/Latin script: "
            "niche, business_name, name, phone, requirement, preferred_slot, notes."
        ),
        parameters=SAVE_LEAD_PARAMETERS,
    )
    cfg = types.GenerateContentConfig(
        system_instruction=build_system_prompt(
            niche_id=resolved_niche,
            business_name=resolved_business,
            language=resolved_language,
        ),
        tools=[types.Tool(function_declarations=[decl])],
        temperature=0.6,
    )
    contents: list[Any] = []
    for h in history:
        role = h.get("role", "user")
        gemini_role = "model" if role in {"assistant", "model"} else "user"
        contents.append(types.Content(role=gemini_role, parts=[types.Part(text=h.get("content", ""))]))
    contents.append(user_text)

    resp = await client.aio.models.generate_content(model=s.gemini_model, contents=contents, config=cfg)
    text, funcs = "", []
    cand = resp.candidates[0] if getattr(resp, "candidates", None) else None
    if cand and cand.content and cand.content.parts:
        for p in cand.content.parts:
            if getattr(p, "function_call", None):
                args = dict(p.function_call.args) if p.function_call.args else {}
                args.setdefault("niche", resolved_niche)
                args.setdefault("business_name", resolved_business)
                funcs.append({"name": p.function_call.name, "args": args})
            elif getattr(p, "text", None):
                text += p.text
    return {
        "provider": "gemini",
        "model": s.gemini_model,
        "niche": resolved_niche,
        "language": resolved_language,
        "business_name": resolved_business,
        "reply": text,
        "lead_calls": funcs,
    }


async def _test_chat_openai(
    s,
    user_text: str,
    history: list[dict[str, str]],
    *,
    niche_id: str = DEFAULT_NICHE_ID,
    business_name: str | None = None,
    language: str = DEFAULT_LANGUAGE,
) -> dict[str, Any]:
    """Call OpenAI (text-only) with the dynamic system prompt + save_lead tool."""
    from openai import AsyncOpenAI

    resolved_niche = get_niche(niche_id)["id"]
    resolved_business = resolve_business_name(resolved_niche, business_name)
    resolved_language = normalize_language(language)
    client = AsyncOpenAI(api_key=s.openai_api_key)
    messages: list[dict[str, Any]] = [
        {
            "role": "system",
            "content": build_system_prompt(
                niche_id=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
            ),
        }
    ]
    for h in history:
        messages.append({"role": h.get("role", "user"), "content": h.get("content", "")})
    messages.append({"role": "user", "content": user_text})

    resp = await client.chat.completions.create(
        model=s.openai_model,
        messages=messages,
        tools=[_save_lead_tool_schema_openai(resolved_niche, resolved_business)],
        temperature=0.6,
    )
    choice = resp.choices[0]
    text = choice.message.content or ""
    funcs = []
    for tc in getattr(choice.message, "tool_calls", None) or []:
        args = json.loads(tc.function.arguments or "{}")
        args.setdefault("niche", resolved_niche)
        args.setdefault("business_name", resolved_business)
        funcs.append({"name": tc.function.name, "args": args})
    return {
        "provider": "openai",
        "model": s.openai_model,
        "niche": resolved_niche,
        "language": resolved_language,
        "business_name": resolved_business,
        "reply": text,
        "lead_calls": funcs,
    }


@app.post("/test-chat")
async def test_chat(req: TestChatRequest, request: Request) -> JSONResponse:
    """Test the native-script LLM prompt + lead-JSON extraction via text.

    Uses only the LLM (Gemini or OpenAI) — no STT/TTS — so it costs nothing on
    the voice providers while you tune prompts. Logs the call and transcript in
    SQLite; if ``save_lead`` fires, persists the lead, links ``calls.lead_id``,
    and triggers the async CRM webhook sync.
    """
    _require_session(request)
    _require_csrf_safe(request)
    s = get_settings()
    try:
        niche = get_niche(req.niche)
        resolved_language = normalize_language(req.language)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    resolved_niche = niche["id"]
    resolved_business = resolve_business_name(resolved_niche, req.business_name)

    # Allow the test UI to try either provider without editing .env.
    provider = req.provider or s.llm_provider
    if provider == "gemini" and not s.gemini_configured:
        return JSONResponse(status_code=400, content={"error": "GEMINI_API_KEY is not set in .env."})
    if provider != "gemini" and not s.openai_configured:
        return JSONResponse(status_code=400, content={"error": "OPENAI_API_KEY is not set in .env."})

    history_dicts = req.history_as_dicts()
    call_id: str | None = None
    try:
        requested_call_id = (req.call_id or "").strip() or None
        if requested_call_id and db.call_exists(requested_call_id):
            call_id = requested_call_id
        else:
            seeded_transcript: list[dict[str, Any]] = []
            now_ts = db.utc_now_iso()
            for item in history_dicts:
                content = (item.get("content") or "").strip()
                if not content:
                    continue
                seeded_transcript.append(
                    {"role": item["role"], "text": content, "ts": now_ts}
                )
            call_id = db.create_call(
                channel="text",
                niche=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
                speaker=None,
                call_id=requested_call_id,
                status="active",
                transcript=seeded_transcript,
            )
        db.append_call_message(call_id, "user", req.message)
    except Exception:
        logger.exception("Failed initializing text call log in SQLite")

    try:
        if provider == "gemini":
            out = await _test_chat_gemini(
                s,
                req.message,
                history_dicts,
                niche_id=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
            )
        else:
            out = await _test_chat_openai(
                s,
                req.message,
                history_dicts,
                niche_id=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
            )
    except Exception as exc:
        logger.warning("test-chat ({}) failed: {}", provider, exc)
        if call_id:
            try:
                db.complete_call(call_id, status="error")
            except Exception:
                logger.exception("Failed marking text call {} as error", call_id)
        return JSONResponse(status_code=502, content={"error": str(exc), "call_id": call_id})

    saved_leads: list[dict[str, Any]] = []
    if call_id:
        try:
            reply_text = (out.get("reply") or "").strip()
            if reply_text:
                db.append_call_message(call_id, "assistant", reply_text)

            for fc in out.get("lead_calls") or []:
                if fc.get("name") != "save_lead":
                    continue
                args = fc.get("args") or {}
                lead_record = db.save_lead(
                    call_id=call_id,
                    niche=resolved_niche,
                    business_name=resolved_business,
                    language=resolved_language,
                    name=str(args.get("name") or ""),
                    phone=str(args.get("phone") or ""),
                    requirement=str(args.get("requirement") or ""),
                    preferred_slot=str(args.get("preferred_slot") or ""),
                    notes=str(args.get("notes") or ""),
                    webhook_status="not_configured",
                )
                initial_status, _ = schedule_lead_webhook(
                    lead_record, request_origin=_server_origin(request)
                )
                lead_record["webhook_status"] = initial_status
                fc["lead_id"] = lead_record["id"]
                fc["webhook_status"] = initial_status
                saved_leads.append(lead_record)

            db.complete_call(call_id, status="completed")
        except Exception:
            logger.exception("Failed persisting text call/lead for call {}", call_id)

    out["call_id"] = call_id
    out["saved_leads"] = saved_leads
    return JSONResponse(content=out)


# ---------------------------------------------------------------------------
# Real-time voice (scaffold: browser mic now, Plivo 8 kHz in Prompt 2)
# ---------------------------------------------------------------------------
@app.websocket("/ws/voice")
async def ws_voice(websocket: WebSocket) -> None:
    """Accept a realtime voice session and run the Pipecat pipeline.

    Optional query params (for live browser testing without restarting):
      - ``niche``: business niche id (default: ``skin_hair``)
      - ``language``: ``hi-IN`` (default), ``mr-IN``, or ``en-IN``
      - ``business_name``: live demo override for the active business name
      - ``speaker``: valid ``bulbul:v4-flash`` speaker ID
      - ``pace``: speech speed multiplier (0.5–2.0)

    Browser mic tests use 16 kHz. For the Plivo telephony stream, set
    ``AUDIO_SAMPLE_RATE=8000`` and attach ``PlivoSerializer`` to the transport.

    Security (hijack protection, checklist #26): the HttpOnly session cookie
    is validated on the handshake and the ``Origin`` header must match this
    host (or an ``ALLOWED_ORIGINS`` entry). On any failure the socket is
    accepted then immediately closed with code ``1008`` (policy violation) —
    Starlette auto-closes when the handler returns, so no pipeline resources
    are consumed. Per-account / global concurrent-session limits prevent
    API-credit draining.
    """
    # --- Origin validation ---------------------------------------------------
    host = (websocket.headers.get("host") or "").strip().rstrip("/")
    origin = (websocket.headers.get("origin") or "").strip().rstrip("/")
    forwarded_proto = (websocket.headers.get("x-forwarded-proto") or "").strip().lower()
    ws_scheme = "wss" if (forwarded_proto == "https" or websocket.url.scheme == "https") else "ws"
    server_ws_origin = f"{ws_scheme}://{host}"
    origin_ok = (
        not origin
        or origin == server_ws_origin
        or origin in _cors_origins
    )
    user = _session_user(websocket)

    await websocket.accept()

    if not origin_ok:
        logger.warning("Rejected /ws/voice handshake: disallowed Origin '{}' host={}", origin, host)
        await _ws_reject_close(websocket, "disallowed origin")
        return
    if user is None:
        logger.warning("Rejected /ws/voice handshake: missing or invalid session cookie")
        await _ws_reject_close(websocket, "unauthenticated")
        return
    username = user.username

    # --- Concurrency limits (prevents API-credit draining) ------------------
    ok, reason = security.ws_acquire_session(username)
    if not ok:
        logger.warning("Rejected /ws/voice for {}: {}", username, reason)
        await _ws_reject_close(websocket, reason)
        return

    s = get_settings()
    missing = []
    if not s.sarvam_configured:
        missing.append("SARVAM_API_KEY")
    if not s.llm_key_available:
        missing.append("GEMINI_API_KEY" if s.llm_provider == "gemini" else "OPENAI_API_KEY")
    if missing:
        await websocket.send_json(
            {
                "type": "error",
                "message": "API keys not configured. Add these to .env and restart: "
                + ", ".join(missing),
                "missing": missing,
            }
        )
        await websocket.close()
        return

    raw_niche = (websocket.query_params.get("niche") or "").strip() or None
    raw_language = (websocket.query_params.get("language") or "").strip() or None
    raw_business = (websocket.query_params.get("business_name") or "").strip() or None
    raw_speaker = (websocket.query_params.get("speaker") or "").strip() or None
    raw_pace = (websocket.query_params.get("pace") or "").strip() or None

    try:
        niche = get_niche(raw_niche)
        resolved_language = normalize_language(raw_language)
    except ValueError as exc:
        await websocket.send_json({"type": "error", "message": str(exc)})
        await websocket.close()
        return
    resolved_niche = niche["id"]
    resolved_business = resolve_business_name(resolved_niche, raw_business)

    tts_speaker: str | None = None
    if raw_speaker is not None:
        if s.tts_model == "bulbul:v4-flash":
            allowed_speakers = set(BULBUL_V4_FLASH_SPEAKERS) | {s.sarvam_tts_speaker}
            if raw_speaker not in allowed_speakers:
                await websocket.send_json(
                    {
                        "type": "error",
                        "message": (
                            f"Unsupported bulbul:v4-flash speaker '{raw_speaker}'. "
                            f"Valid options: {', '.join(sorted(allowed_speakers))}"
                        ),
                    }
                )
                await websocket.close()
                return
        tts_speaker = raw_speaker

    tts_pace: float | None = None
    if raw_pace is not None:
        try:
            parsed_pace = float(raw_pace)
        except ValueError:
            await websocket.send_json(
                {
                    "type": "error",
                    "message": f"Invalid pace '{raw_pace}'. Must be a number between 0.5 and 2.0.",
                }
            )
            await websocket.close()
            return
        if not math.isfinite(parsed_pace) or not (0.5 <= parsed_pace <= 2.0):
            await websocket.send_json(
                {
                    "type": "error",
                    "message": f"Invalid pace {parsed_pace}. Must be between 0.5 and 2.0.",
                }
            )
            await websocket.close()
            return
        tts_pace = parsed_pace

    resolved_speaker = tts_speaker or s.sarvam_tts_speaker
    logger.info(
        "Voice session opened on /ws/voice (niche={}, language={}, business='{}', speaker={}, pace={})",
        resolved_niche,
        resolved_language,
        resolved_business,
        resolved_speaker,
        s.sarvam_tts_pace if tts_pace is None else tts_pace,
    )
    call_id: str | None = None
    try:
        call_id = db.create_call(
            channel="voice",
            niche=resolved_niche,
            business_name=resolved_business,
            language=resolved_language,
            speaker=resolved_speaker,
            status="active",
        )
    except Exception:
        logger.exception("Failed creating voice call row in SQLite")

    call_status = "completed"
    runner = None
    try:
        runner = await start_voice_session(
            websocket,
            tts_speaker=tts_speaker,
            tts_pace=tts_pace,
            niche_id=resolved_niche,
            business_name=resolved_business,
            language=resolved_language,
            call_id=call_id,
        )
        await runner.run()  # blocks until disconnect/timeout cancels the session
    except WebSocketException:
        raise
    except Exception:
        call_status = "error"
        logger.exception("Voice session error")
    finally:
        if runner is not None:
            await stop_voice_session(runner)
        if call_id:
            try:
                db.complete_call(call_id, status=call_status)
            except Exception:
                logger.exception("Failed finalizing voice call row {}", call_id)
        try:
            await websocket.close()
        except Exception:
            pass
        security.ws_release_session(username)


# ---------------------------------------------------------------------------
# Public Website AI Voice Widget
# ---------------------------------------------------------------------------
def _widget_error(status_code: int, message: str) -> JSONResponse:
    """Return a consistent JSON error containing both ``error`` and ``detail``."""
    return JSONResponse(
        status_code=status_code,
        content={"ok": False, "error": message, "detail": message},
    )


@app.get("/widget-frame", response_model=None, include_in_schema=False)
async def widget_frame() -> HTMLResponse:
    """Serve the iframe UI for the public embedded widget.

    Public (no admin session). Builds ``Content-Security-Policy`` with
    unquoted ``frame-ancestors 'self' <origins>`` straight from
    ``os.getenv("WIDGET_ALLOWED_ORIGINS")`` so the document may only be framed
    by allowed origins — while ``X-Frame-Options: DENY`` stays on ``/``,
    ``/login``, and all admin pages. Injects the configured
    ``WIDGET_MAX_SECONDS`` duration so initial HTML never shows stale limits.
    """
    csp = _widget_frame_csp(_widget_frame_allowed_origins())
    max_seconds = min(int(get_settings().widget_max_seconds or 90), 90)
    timer_text = f"{max_seconds // 60:02d}:{max_seconds % 60:02d}"
    html = (_STATIC_DIR / "widget-frame.html").read_text(encoding="utf-8")
    html = (
        html.replace("__WIDGET_MAX_SECONDS__", str(max_seconds))
        .replace("__WIDGET_MAX_TIMER__", timer_text)
    )
    return HTMLResponse(
        content=html,
        headers={"Content-Security-Policy": csp},
    )


_WIDGET_JS_PLACEHOLDER = '"__WIDGET_SERVER_ORIGIN__"'


@app.get("/widget.js", response_model=None, include_in_schema=False)
async def widget_js(request: Request) -> Response:
    """Serve the 1-line public embed script that injects the floating button.

    Public. The static template at ``static/widget.js`` carries a quoted
    ``"__WIDGET_SERVER_ORIGIN__"`` string-literal placeholder that is replaced
    once per request with ``json.dumps(root)`` so the injected value is always
    a single valid JavaScript string literal pointing back at *this* server
    (never a hardcoded loopback address and never double-quoted). The origin
    is resolved by :func:`app.widget.widget_public_root` from
    ``PUBLIC_BASE_URL`` (if set) or the request's ``Host`` /
    ``X-Forwarded-Proto`` / ``X-Forwarded-Host`` headers. It reads its
    (secret-free) config from ``GET /api/widget/config`` and opens the
    sandboxed ``/widget-frame``.
    """
    root = widget.widget_public_root(request.headers)
    template = (_STATIC_DIR / "widget.js").read_text(encoding="utf-8")
    if template.count(_WIDGET_JS_PLACEHOLDER) != 1:
        raise RuntimeError(
            f"Expected exactly 1 {_WIDGET_JS_PLACEHOLDER} placeholder in static/widget.js"
        )
    body = template.replace(_WIDGET_JS_PLACEHOLDER, json.dumps(root), 1)
    # The body differs per Host only when PUBLIC_BASE_URL is unset; vary on it.
    vary = "Host" if not get_settings().public_base_url else "Accept-Encoding"
    return Response(content=body, media_type="application/javascript", headers={"Vary": vary})


class WidgetTokenRequest(BaseModel):
    """Strict request schema for the public widget token endpoint."""

    # Cloudflare Turnstile response tokens can be up to 2048 chars; allow headroom.
    turnstile_token: str | None = Field(default=None, max_length=4096)
    niche: str | None = Field(default=None, max_length=64)
    language: str | None = Field(default=None, max_length=16)
    parent_origin: str | None = Field(default=None, max_length=512)
    origin: str | None = Field(default=None, max_length=512)


class WidgetChatRequest(BaseModel):
    """Strict request schema for the public widget text-chat endpoint."""

    message: str = Field(min_length=1, max_length=2000)
    turnstile_token: str | None = Field(default=None, max_length=4096)
    chat_session_token: str | None = Field(default=None, max_length=1024)
    chat_token: str | None = Field(default=None, max_length=1024)
    niche: str | None = Field(default=None, max_length=64)
    language: str | None = Field(default=None, max_length=16)
    business_name: str | None = Field(default=None, max_length=200)
    parent_origin: str | None = Field(default=None, max_length=512)
    origin: str | None = Field(default=None, max_length=512)


def _verify_widget_request_origin(
    request: Request,
    parent_origin_raw: str | None,
    *,
    surface: str = "Widget",
) -> tuple[str, JSONResponse | None]:
    """Enforce ``WIDGET_ALLOWED_ORIGINS`` + self-iframe origin on public widget APIs.

    Returns ``(bound_origin, error_response)``. When ``error_response`` is not
    ``None`` the caller must return it immediately (fail-closed 403).
    """
    allowed = widget.widget_allowed_origins()
    if not allowed:
        return "", _widget_error(403, "widget not configured")

    origin = widget.normalize_origin(request.headers.get("origin"))
    self_origins = widget.request_self_origins(request.headers, url_scheme=request.url.scheme)
    is_allowed_origin = bool(origin) and widget.origin_is_allowed(origin, allowed)
    is_self_origin = bool(origin) and widget.origin_in_set(origin, self_origins)

    parent_origin = widget.normalize_origin(parent_origin_raw)
    if parent_origin and not widget.origin_is_allowed(parent_origin, allowed):
        logger.warning(
            "{} rejected: disallowed parent_origin '{}' (Origin='{}')",
            surface,
            parent_origin,
            request.headers.get("origin"),
        )
        return "", _widget_error(403, "parent origin not allowed")

    if not origin or (not is_allowed_origin and not is_self_origin):
        logger.warning("{} rejected: disallowed Origin '{}'", surface, request.headers.get("origin"))
        return "", _widget_error(403, "origin not allowed")

    return parent_origin or origin, None


def _widget_chat_lead_confirmation(language: str, lead_args: dict[str, Any] | None = None) -> str:
    """Short native-script confirmation reply if Gemini calls ``save_lead`` with no text."""
    name = str((lead_args or {}).get("name") or "").strip()
    if language == "mr-IN":
        who = f", {name}" if name else ""
        return f"धन्यवाद{who}! मी तुमची माहिती नोट करून घेतली आहे. आमची टीम लवकरच संपर्क करून कन्फर्म करेल."
    if language == "en-IN":
        who = f", {name}" if name else ""
        return f"Thank you{who}! I've noted down your details. Our team will reach out shortly to confirm."
    who = f", {name} जी" if name else ""
    return f"धन्यवाद{who}! मैंने आपकी डिटेल्स नोट कर ली हैं। हमारी टीम जल्द ही आपसे संपर्क करके कन्फर्म करेगी।"


@app.post("/api/widget/token", include_in_schema=False)
async def api_widget_token(req: WidgetTokenRequest, request: Request) -> JSONResponse:
    """Mint a single-use, HMAC-signed public widget call token.

    Public on purpose (the embedding site has no admin session) but gated by:

      1. strict ``Origin`` check: either an entry in ``WIDGET_ALLOWED_ORIGINS``
         (never ``*``) OR this server's own origin (same-origin ``/widget-frame``
         iframe, whose ``CSP frame-ancestors`` restricts framing to allowed
         sites). When ``parent_origin`` / ``origin`` is passed in the body it
         must match ``WIDGET_ALLOWED_ORIGINS``;
      2. per-IP session quota (3/hour, 10/day) -> 429;
      3. optional Cloudflare Turnstile verification;
      4. a global active-call concurrency cap -> 503 when busy.

    Returns ``{"token", "max_seconds", "ws_url"}`` for the widget UI.
    """
    s = get_settings()
    bound_origin, err = _verify_widget_request_origin(
        request, req.parent_origin or req.origin, surface="Widget token"
    )
    if err is not None:
        return err

    client_ip = _client_ip(request)

    # Global concurrency cap for *live* public widget calls. Soft check here
    # (503 when full); the binding gate happens again at websocket start so a
    # token can only be opened while a line is actually free.
    if not security.widget_can_accept_live_session():
        logger.warning("Widget token rejected: all lines busy ({} live)", security.widget_live_session_count())
        return _widget_error(503, "All AI lines busy, please try again in a minute")

    # Optional Cloudflare Turnstile (server-side verification).
    if s.widget_turnstile_enabled:
        good, detail = security.verify_turnstile(
            req.turnstile_token or "", client_ip=client_ip, secret=s.turnstile_secret_key
        )
        if not good:
            return _widget_error(400, detail)

    # Per-IP quota (hourly + daily), recorded only on the successful path.
    ok, reason = security.widget_record_session(client_ip)
    if not ok:
        logger.warning("Widget token rate-limited ip={} reason={}", client_ip, reason)
        return _widget_error(429, "Too many AI calls from this network. Please try again later.")

    max_seconds = min(int(s.widget_max_seconds or 90), 90)
    token = widget.issue_widget_token(client_ip=client_ip, origin=bound_origin)

    # The ws_url is built from the request host (preferring X-Forwarded-Host)
    # so the widget UI connects back to this same deployment (wss over TLS).
    fwd_host = (request.headers.get("x-forwarded-host") or "").strip()
    host = (
        fwd_host.split(",")[0].strip().rstrip("/")
        if fwd_host
        else (request.headers.get("host") or "").strip().rstrip("/")
    )
    secure = _request_is_http_secure(request)
    ws_url = widget.build_widget_ws_url(host, secure=secure, token=token)

    payload = widget.widget_token_response_payload(
        token, ws_url=ws_url, max_seconds=max_seconds
    )
    payload["niche"] = (req.niche or DEFAULT_NICHE_ID)
    payload["language"] = (req.language or DEFAULT_LANGUAGE)
    return JSONResponse(content=payload)


@app.post("/api/widget/chat", include_in_schema=False)
async def api_widget_chat(req: WidgetChatRequest, request: Request) -> JSONResponse:
    """Public text-chat endpoint for the embeddable widget (Gemini LLM only).

    Gated by the same ``WIDGET_ALLOWED_ORIGINS`` + self-iframe origin allowlist
    as ``/api/widget/token``, optional Cloudflare Turnstile verification (verified
    once per signed chat session), and a per-IP rate limit (20 messages/hour/IP
    -> HTTP 429). Never invokes Sarvam STT/TTS. Leads extracted by the Gemini
    ``save_lead`` tool are persisted with ``source="website_widget_chat"``.
    """
    s = get_settings()
    bound_origin, err = _verify_widget_request_origin(
        request, req.parent_origin or req.origin, surface="Widget chat"
    )
    if err is not None:
        return err

    user_message = req.message.strip()
    if not user_message:
        return _widget_error(400, "Message cannot be empty.")

    client_ip = _client_ip(request)
    raw_chat_token = (req.chat_session_token or req.chat_token or "").strip()
    session: dict[str, Any] | None = None
    if raw_chat_token:
        session, sess_err = security.widget_get_chat_session(
            raw_chat_token, client_ip=client_ip, origin=bound_origin
        )
        if session is None:
            logger.warning("Widget chat rejected: invalid session ({}) ip={}", sess_err, client_ip)
            return JSONResponse(
                status_code=403,
                content={
                    "ok": False,
                    "error": "Chat session expired. Please send your message again.",
                    "detail": "Chat session expired. Please send your message again.",
                    "code": "session_expired",
                },
            )

    raw_niche = (
        req.niche.strip()
        if req.niche and req.niche.strip()
        else (session["niche"] if session else DEFAULT_NICHE_ID)
    )
    raw_language = (
        req.language.strip()
        if req.language and req.language.strip()
        else (session["language"] if session else DEFAULT_LANGUAGE)
    )
    try:
        niche = get_niche(raw_niche)
        resolved_language = normalize_language(raw_language)
    except ValueError as exc:
        return _widget_error(400, str(exc))
    resolved_niche = niche["id"]
    resolved_business = resolve_business_name(resolved_niche, req.business_name)

    if session is None and s.widget_turnstile_enabled:
        good, detail = security.verify_turnstile(
            req.turnstile_token or "", client_ip=client_ip, secret=s.turnstile_secret_key
        )
        if not good:
            return _widget_error(403, detail)

    ok, retry_after = security.widget_record_chat_message(client_ip)
    if not ok:
        logger.warning("Widget chat rate-limited ip={}", client_ip)
        resp = _widget_error(
            429, "Too many chat messages from this network. Please try again later."
        )
        resp.headers["Retry-After"] = str(retry_after)
        return resp

    if not s.gemini_configured:
        return _widget_error(503, "AI chat is not configured right now.")

    history = session["history"] if session else []
    call_id: str | None = session["call_id"] if session else None
    created_new_call = False
    try:
        if not call_id or not db.call_exists(call_id):
            call_id = db.create_call(
                channel="text",
                niche=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
                speaker=None,
                status="active",
            )
            created_new_call = True
        db.append_call_message(call_id, "user", user_message)
    except Exception:
        logger.exception("Failed initializing widget chat call log in SQLite")

    try:
        out = await _test_chat_gemini(
            s,
            user_message,
            history,
            niche_id=resolved_niche,
            business_name=resolved_business,
            language=resolved_language,
        )
    except Exception as exc:
        logger.warning("widget-chat (gemini) failed: {}", exc)
        if call_id and created_new_call:
            try:
                db.complete_call(call_id, status="error")
            except Exception:
                logger.exception("Failed marking widget chat call {} as error", call_id)
        return _widget_error(502, "Could not generate a reply right now. Please try again.")

    saved_leads: list[dict[str, Any]] = []
    first_lead_args: dict[str, Any] | None = None
    for fc in out.get("lead_calls") or []:
        if fc.get("name") != "save_lead":
            continue
        args = fc.get("args") or {}
        if first_lead_args is None:
            first_lead_args = args
        try:
            lead_record = db.save_lead(
                call_id=call_id,
                niche=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
                name=str(args.get("name") or ""),
                phone=str(args.get("phone") or ""),
                requirement=str(args.get("requirement") or ""),
                preferred_slot=str(args.get("preferred_slot") or ""),
                notes=str(args.get("notes") or ""),
                source=widget.LEAD_SOURCE_WIDGET_CHAT,
                webhook_status="not_configured",
            )
            schedule_lead_webhook(lead_record, request_origin=_server_origin(request))
            saved_leads.append(
                {
                    "id": lead_record["id"],
                    "name": lead_record["name"],
                    "requirement": lead_record["requirement"],
                    "preferred_slot": lead_record["preferred_slot"],
                    "source": lead_record["source"],
                }
            )
        except Exception:
            logger.exception("Failed persisting widget chat lead for call {}", call_id)

    reply_text = (out.get("reply") or "").strip()
    if not reply_text and first_lead_args is not None:
        reply_text = _widget_chat_lead_confirmation(resolved_language, first_lead_args)

    if call_id:
        try:
            if reply_text:
                db.append_call_message(call_id, "assistant", reply_text)
            db.complete_call(call_id, status="completed")
        except Exception:
            logger.exception("Failed finalizing widget chat call {}", call_id)

    if session is None:
        chat_token = security.widget_create_chat_session(
            client_ip=client_ip,
            origin=bound_origin,
            niche=resolved_niche,
            language=resolved_language,
            call_id=call_id,
        )
    else:
        chat_token = raw_chat_token
    security.widget_append_chat_turn(
        chat_token,
        user_text=user_message,
        assistant_text=reply_text,
        niche=resolved_niche,
        language=resolved_language,
        call_id=call_id,
    )

    return JSONResponse(
        content={
            "ok": True,
            "reply": reply_text,
            "chat_session_token": chat_token,
            "chat_token": chat_token,
            "call_id": call_id,
            "niche": resolved_niche,
            "business_name": resolved_business,
            "language": resolved_language,
            "lead_saved": bool(saved_leads),
            "saved_leads": saved_leads,
        }
    )


@app.get("/api/widget/config", include_in_schema=False)
async def api_widget_config() -> dict[str, Any]:
    """Public, secret-free widget configuration for the embed UI."""
    return widget.widget_config_public()


@app.get("/api/widget/status", include_in_schema=False)
async def api_widget_status(request: Request) -> dict[str, Any]:
    """Auth-protected widget status for the dashboard Integrations card."""
    _require_session(request)
    return widget.widget_config_admin()


@app.websocket("/ws/widget-voice")
async def ws_widget_voice(websocket: WebSocket) -> None:
    """Dedicated public voice websocket for the embedded widget.

    Distinct from ``/ws/voice`` (admin dashboard) in three ways:

      * authenticates a *single-use signed token* (query param) instead of the
        admin session cookie — and consumes it atomically so it cannot replay;
      * enforces a strict server-side call cap (``WIDGET_MAX_SECONDS``, ≤90s):
        a gentle wrap-up a few seconds before, then a clean teardown at the cap
        so no extra API billing occurs;
      * tags captured leads with ``source="website_widget"`` so they land in the
        Leads CRM with the WhatsApp button.

    On any token/origin rejection the socket is accepted then closed with
    close code ``1008`` (policy violation) before any pipeline is started.
    """
    allowed = widget.widget_allowed_origins()
    if not allowed:
        await websocket.accept()
        await _ws_reject_close(websocket, "widget not configured")
        return

    token = (websocket.query_params.get("token") or "").strip()
    client_ip = widget.client_ip_from_headers(websocket.headers)
    ws_origin = widget.normalize_origin(websocket.headers.get("origin"))

    origin_ok, origin_reason = widget.widget_ws_origin_ok(websocket)
    if origin_ok:
        self_origins = widget.request_self_origins(
            websocket.headers, url_scheme=websocket.url.scheme
        )
        is_self_origin = bool(ws_origin) and widget.origin_in_set(ws_origin, self_origins)
        tok_ok, tok_reason = widget.validate_widget_token(
            token,
            client_ip=client_ip,
            ws_origin=ws_origin,
            is_self_origin=is_self_origin,
        )
    else:
        tok_ok, tok_reason = False, ""

    await websocket.accept()
    if not origin_ok:
        logger.warning("Rejected /ws/widget-voice: {}", origin_reason)
        await _ws_reject_close(websocket, origin_reason)
        return
    if not tok_ok:
        logger.warning("Rejected /ws/widget-voice token: {} ip={}", tok_reason, client_ip)
        await _ws_reject_close(websocket, f"invalid widget token ({tok_reason})")
        return

    # Binding concurrency gate: a live line is required to open the pipeline.
    # The single-use token has already been consumed, so only its original
    # holder can reach here.
    if not security.widget_acquire_session():
        logger.warning("Widget WS rejected: all AI lines busy ({} live)", security.widget_live_session_count())
        await _ws_reject_close(websocket, "all AI lines busy, try again in a minute")
        return

    s = get_settings()
    missing = []
    if not s.sarvam_configured:
        missing.append("SARVAM_API_KEY")
    if not s.llm_key_available:
        missing.append("GEMINI_API_KEY" if s.llm_provider == "gemini" else "OPENAI_API_KEY")
    if missing:
        security.widget_release_session()
        await websocket.send_json(
            {"type": "error", "message": "AI is not configured. " + ", ".join(missing), "missing": missing}
        )
        await websocket.close()
        return

    # Resolve session params with safe defaults (the widget passes these as
    # query params from the embed script attributes).
    raw_niche = (websocket.query_params.get("niche") or "").strip() or None
    raw_language = (websocket.query_params.get("language") or "").strip() or None
    raw_business = (websocket.query_params.get("business_name") or "").strip() or None
    try:
        niche = get_niche(raw_niche)
        resolved_language = normalize_language(raw_language)
    except ValueError as exc:
        security.widget_release_session()
        await websocket.send_json({"type": "error", "message": str(exc)})
        await websocket.close()
        return
    resolved_niche = niche["id"]
    resolved_business = resolve_business_name(resolved_niche, raw_business)

    cap_sec = min(int(s.widget_max_seconds or 90), 90)
    logger.info(
        "Public widget voice call started niche={} language={} business='{}' cap={}s ip={}",
        resolved_niche, resolved_language, resolved_business, cap_sec, client_ip,
    )

    call_id: str | None = None
    try:
        call_id = db.create_call(
            channel="voice",
            niche=resolved_niche,
            business_name=resolved_business,
            language=resolved_language,
            speaker=None,
            status="active",
        )
    except Exception:
        logger.exception("Failed creating widget call row in SQLite")

    call_status = "completed"
    runner = None
    try:
        runner = await start_voice_session(
            websocket,
            niche_id=resolved_niche,
            business_name=resolved_business,
            language=resolved_language,
            call_id=call_id,
            lead_source=widget.LEAD_SOURCE_WIDGET,
            max_session_seconds=cap_sec,
        )
        await runner.run()
    except WebSocketException:
        raise
    except Exception:
        call_status = "error"
        logger.exception("Widget voice session error")
    finally:
        if runner is not None:
            await stop_voice_session(runner)
        if call_id:
            try:
                db.complete_call(call_id, status=call_status)
            except Exception:
                logger.exception("Failed finalizing widget call row {}", call_id)
        try:
            await websocket.close()
        except Exception:
            pass
        security.widget_release_session()


# ---------------------------------------------------------------------------
# SaaS Dashboard, Calls, Leads, Settings & Webhook REST APIs
# ---------------------------------------------------------------------------
class LeadStatusUpdateRequest(BaseModel):
    lead_status: Literal["new", "contacted", "converted"]


class SettingsUpdateRequest(BaseModel):
    webhook_url: str | None = Field(default=None, max_length=2048)
    webhook_secret: str | None = Field(default=None, max_length=512)
    clear_webhook_secret: bool = False
    default_business_name: str | None = Field(default=None, max_length=200)
    default_niche: str | None = Field(default=None, max_length=64)
    default_language: str | None = Field(default=None, max_length=16)


def _require_csrf_safe(request: Request) -> None:
    """Block state-changing calls coming from a disallowed cross-origin (CSRF)."""
    if _cross_origin_blocked(request):
        raise HTTPException(status_code=403, detail="Cross-origin request blocked")


def _validate_webhook_url(url: str, *, request: Request) -> None:
    """Reject SSRF payloads before a webhook URL is stored or delivered."""
    ok, reason = security.validate_outbound_webhook_url(url, request_origin=_server_origin(request))
    if not ok:
        raise HTTPException(status_code=400, detail=reason)


_LEAD_CSV_COLUMNS: tuple[str, ...] = (
    "id",
    "call_id",
    "niche",
    "business_name",
    "language",
    "name",
    "phone",
    "requirement",
    "preferred_slot",
    "notes",
    "source",
    "lead_status",
    "webhook_status",
    "webhook_http_code",
    "webhook_response",
    "created_at",
)


@app.get("/api/dashboard/stats")
async def api_dashboard_stats(request: Request) -> dict[str, Any]:
    """Return aggregate KPIs and niche-wise breakdown."""
    _require_session(request)
    return db.get_dashboard_stats()


@app.get("/api/calls")
async def api_list_calls(
    request: Request,
    niche: str | None = Query(default=None),
    channel: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
) -> list[dict[str, Any]]:
    """Return recent calls (newest first) with optional filtering."""
    _require_session(request)
    return db.list_calls(niche=niche, channel=channel, search=search, limit=limit)


@app.get("/api/calls/{call_id}")
async def api_get_call(call_id: str, request: Request) -> dict[str, Any]:
    """Return full call details including parsed transcript and linked lead."""
    _require_session(request)
    call = db.get_call(call_id)
    if call is None:
        raise HTTPException(status_code=404, detail="Call not found")
    return call


@app.get("/api/leads/export.csv")
async def api_export_leads_csv(request: Request) -> StreamingResponse:
    """Download all captured leads as CSV."""
    _require_session(request)
    leads = db.list_all_leads()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_LEAD_CSV_COLUMNS)
    for lead in leads:
        writer.writerow([lead.get(col, "") if lead.get(col) is not None else "" for col in _LEAD_CSV_COLUMNS])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="leads.csv"'},
    )


@app.get("/api/leads")
async def api_list_leads(
    request: Request,
    niche: str | None = Query(default=None),
    webhook_status: str | None = Query(default=None),
    source: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    """Return filtered leads list (newest first)."""
    _require_session(request)
    return db.list_leads(
        niche=niche,
        webhook_status=webhook_status,
        source=source,
        search=search,
        limit=limit,
    )


@app.patch("/api/leads/{lead_id}")
async def api_update_lead(lead_id: str, req: LeadStatusUpdateRequest, request: Request) -> dict[str, Any]:
    """Update a lead's workflow status (new / contacted / converted)."""
    _require_session(request)
    _require_csrf_safe(request)
    updated = db.update_lead_status(lead_id, req.lead_status)
    if updated is None:
        raise HTTPException(status_code=404, detail="Lead not found")
    return updated


@app.post("/api/leads/{lead_id}/retry-webhook")
async def api_retry_lead_webhook(lead_id: str, request: Request) -> dict[str, Any]:
    """Re-fire the CRM webhook for a lead and return updated delivery state."""
    _require_session(request)
    _require_csrf_safe(request)
    lead = db.get_lead(lead_id)
    if lead is None:
        raise HTTPException(status_code=404, detail="Lead not found")
    result = await deliver_lead_webhook(lead, request_origin=_server_origin(request))
    updated_lead = db.get_lead(lead_id) or lead
    return {
        "ok": bool(result.get("sent")),
        "lead": updated_lead,
        "webhook": {
            "webhook_status": result.get("webhook_status"),
            "status_code": result.get("status_code"),
            "attempts": result.get("attempts"),
            "latency_ms": result.get("latency_ms"),
            "response": result.get("response"),
            "error": result.get("error"),
        },
    }


@app.get("/api/settings")
async def api_get_settings(request: Request) -> dict[str, Any]:
    """Read runtime settings (never returns raw ``webhook_secret``)."""
    _require_session(request)
    return db.get_public_settings()


@app.post("/api/settings")
async def api_update_settings(req: SettingsUpdateRequest, request: Request) -> dict[str, Any]:
    """Update webhook URL, optional secret, and default business settings."""
    _require_session(request)
    _require_csrf_safe(request)
    updates: dict[str, str] = {}

    if req.webhook_url is not None:
        url = req.webhook_url.strip()
        if url:
            # SSRF guard: reject loopback / private / link-local / metadata /
            # non-http(s) targets before persisting. The built-in internal
            # receiver URL is the one sanctioned exception (internal mode).
            _validate_webhook_url(url, request=request)
        updates["webhook_url"] = url

    if req.clear_webhook_secret:
        updates["webhook_secret"] = ""
    elif req.webhook_secret is not None and req.webhook_secret.strip():
        updates["webhook_secret"] = req.webhook_secret.strip()

    if req.default_business_name is not None:
        updates["default_business_name"] = req.default_business_name.strip()

    if req.default_niche is not None:
        try:
            updates["default_niche"] = get_niche(req.default_niche)["id"]
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if req.default_language is not None:
        try:
            updates["default_language"] = normalize_language(req.default_language)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return db.update_settings(updates)


@app.post("/api/settings/webhook/test")
async def api_test_webhook(request: Request) -> dict[str, Any]:
    """Fire a dummy test webhook to the configured URL and report outcome."""
    _require_session(request)
    _require_csrf_safe(request)
    return await send_test_webhook(request_origin=_server_origin(request))


@app.post("/api/webhook/test-receiver")
async def api_webhook_test_receiver(request: Request) -> dict[str, Any]:
    """Built-in local echo endpoint for verifying end-to-end webhook sync.

    Public *on purpose* (the CRM "test receiver" toggle points the outbound
    webhook at this URL on the same deployment and the delivery happens
    in-process), but every other dashboard API stays auth-protected.
    """
    raw_body = await request.body()
    try:
        payload: Any = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = {"raw": raw_body.decode("utf-8", errors="replace")}

    sig_header = (request.headers.get("x-webhook-signature") or "").strip()
    _, secret = resolve_webhook_config()
    entry = _receiver_log_entry(
        payload,
        body_bytes=raw_body,
        provided_signature=sig_header,
        secret=secret,
        content_type=request.headers.get("content-type", ""),
    )
    logger.info(
        "Test webhook receiver logged event={} lead_id={} sig_present={} sig_valid={}",
        payload.get("event") if isinstance(payload, dict) else None,
        payload.get("lead_id") if isinstance(payload, dict) else None,
        entry["signature_present"],
        entry["signature_valid"],
    )
    return {"received": True, "ok": True}


@app.get("/api/webhook/test-receiver/logs")
async def api_webhook_test_receiver_logs(request: Request) -> dict[str, Any]:
    """Return the last 10 webhook payloads received by the built-in echo endpoint."""
    _require_session(request)
    logs = list(_WEBHOOK_RECEIVER_LOGS)
    return {"count": len(logs), "logs": logs}


# ---------------------------------------------------------------------------
# Inbound lead webhook (Sarvam Cloud Voice Agent phone leads)
# ---------------------------------------------------------------------------
_NESTED_PAYLOAD_KEYS: tuple[str, ...] = ("arguments", "parameters", "data")


def _first_str(d: dict[str, Any], *keys: str) -> str:
    """Return the first non-empty string value among ``keys`` in ``d``."""
    for key in keys:
        val = d.get(key)
        if val is None:
            continue
        text = str(val).strip()
        if text:
            return text
    return ""


def _flatten_sarvam_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Merge lead fields wrapped in nested ``arguments``/``parameters``/``data``
    objects that some voice tool-caller integrations send, with flat fields
    taking precedence over nested duplicates.
    """
    merged: dict[str, Any] = {}
    for key, value in payload.items():
        if isinstance(value, dict) and key in _NESTED_PAYLOAD_KEYS:
            merged.update(value)
    for key, value in payload.items():
        if not (isinstance(value, dict) and key in _NESTED_PAYLOAD_KEYS):
            merged[key] = value
    return merged


def _sarvam_inbound_authenticated(request: Request, secret: str) -> bool:
    """Check ``X-Webhook-Secret`` header or ``Authorization: Bearer <secret>``."""
    provided = (request.headers.get("x-webhook-secret") or "").strip()
    if not provided:
        auth = (request.headers.get("authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    return bool(provided) and hmac.compare_digest(provided, secret)


@app.post("/api/webhooks/sarvam-lead")
async def api_sarvam_lead_webhook(request: Request) -> JSONResponse:
    """Push a real phone-call lead from the Sarvam Cloud Voice Agent
    (``+918037723168``) directly into the VoiceDesk AI database.

    Accepts flat JSON or payloads with nested ``arguments`` / ``parameters`` /
    ``data`` objects (from voice tool-caller integrations), persists a
    completed voice call row plus a linked lead row, and fires the outgoing
    CRM webhook sync in the background without blocking this response.

    Auth: when ``SARVAM_INBOUND_SECRET`` is set in ``.env``, requests must send
    ``X-Webhook-Secret: <secret>`` or ``Authorization: Bearer <secret>``.
    When unset, the endpoint is open for local testing.

    The endpoint also enforces a per-IP burst limit to keep a compromised or
    misconfigured phone number from flooding the database and webhook engine.
    """
    # --- Inbound burst rate limit (per IP) ---------------------------------
    rl_key = f"sarvam-lead:{_client_ip(request)}"
    limited, wait = security.rate_limited(
        rl_key, security.SARVAM_LEAD_RATE_MAX_ATTEMPTS, security.SARVAM_LEAD_RATE_WINDOW_SEC
    )
    if limited:
        return JSONResponse(
            status_code=429,
            content={"ok": False, "error": f"Rate limited. Retry after ~{max(1, int(wait))}s."},
        )

    s = get_settings()
    secret = (s.sarvam_inbound_secret or "").strip()
    if secret and not _sarvam_inbound_authenticated(request, secret):
        return JSONResponse(
            status_code=401,
            content={"ok": False, "error": "Unauthorized: missing or invalid webhook secret"},
        )

    try:
        raw_body = await request.body()
        if len(raw_body) > security.MAX_REQUEST_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"ok": False, "error": "Request body too large"},
            )
        payload: Any = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = None
    if not isinstance(payload, dict):
        return JSONResponse(
            status_code=400,
            content={"ok": False, "error": "Request body must be a JSON object"},
        )

    fields = _flatten_sarvam_payload(payload)

    # -- Map fields with safe defaults --------------------------------------
    name = _first_str(fields, "name", "full_name", "caller_name") or "Phone Caller"
    phone = _first_str(fields, "phone", "caller_phone", "caller_number")
    # Lowercase the niche so create_call and save_lead store an identical key
    # (save_lead normalizes to lowercase); this keeps dashboard by_niche grouped.
    niche = (_first_str(fields, "niche", "business_type") or "software_pro_demo").strip().lower()
    business_name = _first_str(fields, "business_name") or "Software Pro"
    requirement = _first_str(fields, "requirement", "business_type") or "AI Receptionist Demo"
    preferred_slot = _first_str(fields, "preferred_slot", "preferred_time")

    language = _first_str(fields, "language")
    try:
        language = normalize_language(language or None)
    except ValueError:
        logger.warning(
            "Sarvam lead webhook: unsupported language '{}' — falling back to {}",
            language,
            DEFAULT_LANGUAGE,
        )
        language = DEFAULT_LANGUAGE

    # Combine city / interest_level / extra notes so nothing is lost.
    note_parts: list[str] = []
    city = _first_str(fields, "city")
    interest_level = _first_str(fields, "interest_level")
    if city:
        note_parts.append(f"City: {city}")
    if interest_level:
        note_parts.append(f"Interest: {interest_level}")
    extra_notes = _first_str(fields, "notes")
    if extra_notes:
        note_parts.append(extra_notes)
    notes = " | ".join(note_parts)

    # Optional transcript / summary — store into calls.transcript_json.
    transcript: list[dict[str, Any]] = []
    raw_transcript = fields.get("transcript")
    if isinstance(raw_transcript, str):
        text = raw_transcript.strip()
        if text:
            transcript.append({"role": "user", "text": text, "ts": db.utc_now_iso()})
    elif isinstance(raw_transcript, list):
        for entry in raw_transcript:
            if isinstance(entry, dict) and str(entry.get("text") or "").strip():
                transcript.append(
                    {
                        "role": entry.get("role", "user"),
                        "text": str(entry.get("text") or "").strip(),
                        "ts": entry.get("ts") or db.utc_now_iso(),
                    }
                )
    summary = _first_str(fields, "summary")
    if summary:
        transcript.append({"role": "system", "text": f"Summary: {summary}", "ts": db.utc_now_iso()})

    # -- Persist the call row + linked lead row ------------------------------
    call_id = db.create_call(
        channel="voice",
        niche=niche,
        business_name=business_name,
        language=language,
        speaker="ritu",
        status="completed",
        transcript=transcript,
    )
    try:
        db.complete_call(call_id, status="completed")
    except Exception:
        logger.exception("Failed finalizing Sarvam inbound call row {}", call_id)

    lead_record = db.save_lead(
        call_id=call_id,
        niche=niche,
        business_name=business_name,
        language=language,
        name=name,
        phone=phone,
        requirement=requirement,
        preferred_slot=preferred_slot,
        notes=notes,
        webhook_status="not_configured",
    )

    # Trigger outgoing CRM webhook sync without blocking this HTTP response.
    webhook_status, _ = schedule_lead_webhook(lead_record, request_origin=_server_origin(request))
    lead_record["webhook_status"] = webhook_status
    logger.info(
        "Sarvam lead webhook saved lead_id={} call_id={} name='{}' phone='{}' niche={} webhook_status={}",
        lead_record["id"],
        call_id,
        name,
        phone,
        niche,
        webhook_status,
    )

    return JSONResponse(
        status_code=200,
        content={"ok": True, "lead_id": lead_record["id"], "message": "Lead saved successfully in VoiceDesk AI"},
    )


# ---------------------------------------------------------------------------
# Browser UIs (Client Dashboard, Debug Console, Embeddable Widget)
# Deny-by-default: unauthenticated visitors are redirected to /login.
# ---------------------------------------------------------------------------
@app.get("/", response_model=None, include_in_schema=False)
async def root(request: Request) -> FileResponse | RedirectResponse:
    if _session_user(request) is None:
        return RedirectResponse(url="/login", status_code=302)
    return FileResponse(_STATIC_DIR / "index.html")


@app.get("/dev", response_model=None, include_in_schema=False)
async def dev_console(request: Request) -> FileResponse | RedirectResponse:
    if _session_user(request) is None:
        return RedirectResponse(url="/login", status_code=302)
    return FileResponse(_STATIC_DIR / "dev.html")


@app.get("/widget", response_model=None, include_in_schema=False)
async def widget_ui(request: Request) -> FileResponse | RedirectResponse:
    if _session_user(request) is None:
        return RedirectResponse(url="/login", status_code=302)
    return FileResponse(_STATIC_DIR / "widget.html")


@app.exception_handler(WebSocketException)
async def _ws_exception_handler(websocket: WebSocket, exc: WebSocketException) -> None:
    """Send a WebSocket close with the carried code/reason (e.g. 1008 policy violation)."""
    code = getattr(exc, "code", 1011) or 1011
    reason = getattr(exc, "reason", "") or "policy violation"
    if not isinstance(code, int) or code < 1000 or code > 4999:
        code = 1011
    try:
        await websocket.close(code=code, reason=str(reason)[:120])
    except Exception:
        pass
