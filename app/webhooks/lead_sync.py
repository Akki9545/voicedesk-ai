"""Async CRM lead-sync webhook engine.

Reads the target webhook URL and optional HMAC signing secret dynamically from
the SQLite ``settings`` table (falling back to ``.env`` ``CRM_WEBHOOK_URL`` /
``CRM_WEBHOOK_SECRET``), signs payloads with ``X-Webhook-Signature`` (HMAC-SHA256
hex digest), sends via ``httpx.AsyncClient`` with an 8-second timeout and 1
automatic retry on network/5xx errors, and persists delivery status back to the
``leads`` table.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Callable

import httpx
from loguru import logger

from app import db, security
from app.agent.niches import DEFAULT_LANGUAGE, DEFAULT_NICHE_ID, resolve_business_name
from app.config import get_settings

DEFAULT_WEBHOOK_TIMEOUT_SEC = 8.0
CLIENT_WEBHOOK_TIMEOUT_SEC = 6.0
DEFAULT_WEBHOOK_RETRIES = 1
_RETRY_BACKOFF_SEC = 0.35
_RESPONSE_SNIPPET_LIMIT = 500
_MAX_RESPONSE_BYTES = 16 * 1024  # Cap streamed webhook response body read to 16 KB.

# Keep strong references to background webhook tasks so they are not GC'd.
_BACKGROUND_TASKS: set[asyncio.Task[Any]] = set()

# In-process dispatcher for the built-in test-receiver (SSRF-safe: it records
# the payload to the receiver's log + verifies HMAC without making a
# server-side HTTP call to an arbitrary localhost URL). Registered by
# ``app.main`` at import time. Signature:
# (body_bytes, payload, secret, url) -> dict result compatible with
# ``_post_json_with_retry``'s return shape.
_inprocess_receiver_handler: Callable[[bytes, dict[str, Any], str, str], dict[str, Any]] | None = None


def register_inprocess_receiver_handler(
    handler: Callable[[bytes, dict[str, Any], str, str], dict[str, Any]],
) -> None:
    """Register the in-process built-in test-receiver dispatcher."""
    global _inprocess_receiver_handler
    _inprocess_receiver_handler = handler


def _build_body_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _deliver_internal_receiver(
    payload: dict[str, Any],
    *,
    secret: str,
    url: str,
) -> dict[str, Any] | None:
    """Deliver to the built-in internal test receiver in-process, or None.

    Returns a result dict (compatible with ``_post_json_with_retry``) when the
    URL is the sanctioned internal receiver (internal mode) and a dispatcher
    is registered; otherwise returns ``None`` so the caller uses normal HTTP.
    """
    if not security.is_internal_receiver_url(url):
        return None
    handler = _inprocess_receiver_handler
    if handler is None:
        # No dispatcher registered (e.g. running standalone scripts) — fail
        # closed rather than make an unrestricted localhost HTTP call.
        return {
            "sent": False,
            "status_code": None,
            "response": "internal test receiver unavailable (no in-process dispatcher)",
            "error": "inprocess_receiver_not_available",
            "attempts": 1,
            "latency_ms": 0.0,
        }
    return handler(_build_body_bytes(payload), payload, secret, url)


def _truncate(value: str | None, limit: int = _RESPONSE_SNIPPET_LIMIT) -> str:
    if not value:
        return ""
    return str(value).strip()[:limit]


def _resolve_client_webhook_target(client_id: str | None) -> tuple[dict[str, Any] | None, str]:
    """Return ``(client_row, webhook_url)`` when a client has its own webhook URL."""
    norm_client_id = (client_id or "").strip().lower()
    if not norm_client_id:
        return None, ""
    try:
        client = db.get_client(norm_client_id)
    except Exception:
        client = None
    if not client:
        return None, ""
    client_url = (client.get("webhook_url") or "").strip()
    if not client_url:
        return None, ""
    return client, client_url


def resolve_webhook_config(*, client_id: str | None = None) -> tuple[str, str]:
    """Return ``(webhook_url, webhook_secret)`` from client override, DB settings, or ``.env``."""
    _client, client_url = _resolve_client_webhook_target(client_id)
    if client_url:
        return client_url, ""

    env_settings = get_settings()
    try:
        raw = db.get_raw_settings()
    except Exception:
        raw = {}

    url = (raw.get("webhook_url") or "").strip() or (env_settings.crm_webhook_url or "").strip()
    secret = (raw.get("webhook_secret") or "").strip() or (
        env_settings.crm_webhook_secret or ""
    ).strip()
    return url, secret


def resolve_webhook_url(*, client_id: str | None = None) -> str:
    """Return the active CRM webhook URL, or ``""`` if not configured."""
    url, _ = resolve_webhook_config(client_id=client_id)
    return url


def compute_signature(body_bytes: bytes, secret: str) -> str:
    """Compute HMAC-SHA256 hex digest for ``body_bytes`` using ``secret``."""
    return hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()


def _format_source_label(source: str) -> str:
    s = (source or "voice").strip().lower()
    if s == "website_widget_chat":
        return "Website Chat"
    if s == "website_widget":
        return "Website Voice"
    if s == "voice":
        return "Voice Call"
    if s == "text":
        return "Text Chat"
    return s.replace("_", " ").title() or "AI Receptionist"


_VALID_LEAD_SCORES = frozenset({"hot", "warm", "cold", "spam"})


def _normalize_lead_score(score: str | None) -> str:
    s = (score or "warm").strip().lower()
    return s if s in _VALID_LEAD_SCORES else "warm"


def _single_line_summary(summary: str | None, *, max_chars: int = 220) -> str:
    if not summary:
        return ""
    flat = " ".join(str(summary).split())
    if len(flat) > max_chars:
        flat = flat[: max_chars - 3].rstrip() + "..."
    return flat


def build_whatsapp_lead_text(
    *,
    business_name: str,
    name: str,
    phone: str,
    inquiry: str,
    source: str,
    score: str = "warm",
    summary: str = "",
    is_test: bool = False,
) -> str:
    """Return a crisp, ready-to-send 4-line WhatsApp summary for a lead."""
    badge = f"[{_normalize_lead_score(score).upper()}]"
    header = f"{badge} Test Lead — {business_name}" if is_test else f"{badge} New Lead — {business_name}"
    display_name = (name or "").strip() or "Not shared"
    display_phone = (phone or "").strip() or "Not shared"
    raw_inquiry = (inquiry or "").strip()
    clean_summary = _single_line_summary(summary)
    if raw_inquiry and clean_summary:
        if clean_summary.lower() in raw_inquiry.lower():
            display_inquiry = raw_inquiry
        else:
            display_inquiry = f"{raw_inquiry} — {clean_summary}"
    elif clean_summary:
        display_inquiry = clean_summary
    else:
        display_inquiry = raw_inquiry or "General inquiry"
    display_source = _format_source_label(source)
    return "\n".join(
        [
            header,
            f"Name: {display_name} | Phone: {display_phone}",
            f"Inquiry: {display_inquiry}",
            f"Source: {display_source}",
        ]
    )


def build_client_webhook_payload(
    lead: dict[str, Any],
    *,
    client_slug: str,
    business_name: str,
    event: str = "lead.created",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build the Phase 2A/3A per-client lead webhook payload."""
    lead_id = str(lead.get("id") or lead.get("lead_id") or "").strip()
    name = str(lead.get("name") or "").strip()
    phone = str(lead.get("phone") or "").strip()
    requirement = str(lead.get("requirement") or lead.get("inquiry") or "").strip()
    preferred_slot = str(lead.get("preferred_slot") or "").strip()
    if requirement and preferred_slot:
        inquiry = f"{requirement} ({preferred_slot})"
    else:
        inquiry = requirement or preferred_slot
    source = str(lead.get("source") or "voice").strip() or "voice"
    score = _normalize_lead_score(lead.get("score"))
    summary = str(lead.get("summary") or "").strip()
    status = str(lead.get("status") or "new").strip().lower() or "new"
    created_at = str(lead.get("created_at") or "").strip() or db.utc_now_iso()
    ts = timestamp or db.utc_now_iso()
    resolved_business = (business_name or "").strip() or str(lead.get("business_name") or "").strip()
    whatsapp_text = build_whatsapp_lead_text(
        business_name=resolved_business or client_slug,
        name=name,
        phone=phone,
        inquiry=inquiry,
        source=source,
        score=score,
        summary=summary,
        is_test=(event == "lead.test"),
    )
    return {
        "event": event,
        "timestamp": ts,
        "client_slug": client_slug,
        "business_name": resolved_business,
        "lead": {
            "id": lead_id,
            "name": name,
            "phone": phone,
            "inquiry": inquiry,
            "source": source,
            "status": status,
            "score": score,
            "summary": summary,
            "created_at": created_at,
        },
        "whatsapp_text": whatsapp_text,
    }


def build_lead_webhook_payload(
    *,
    lead_id: str | None = None,
    call_id: str | None = None,
    niche: str = DEFAULT_NICHE_ID,
    business_name: str | None = None,
    language: str = DEFAULT_LANGUAGE,
    name: str = "",
    phone: str = "",
    requirement: str = "",
    preferred_slot: str = "",
    notes: str = "",
    score: str | None = None,
    summary: str | None = None,
    created_at: str | None = None,
    source: str = "ai_voice_agent",
    client_id: str | None = None,
    is_test: bool = False,
) -> dict[str, Any]:
    """Build the standardized ``lead.created`` JSON webhook payload."""
    niche_id = (niche or "").strip().lower() or DEFAULT_NICHE_ID
    resolved_business = (business_name or "").strip() or resolve_business_name(niche_id)
    payload: dict[str, Any] = {
        "event": "lead.created",
        "lead_id": (lead_id or "").strip(),
        "call_id": call_id,
        "niche": niche_id,
        "business_name": resolved_business,
        "language": (language or "").strip() or DEFAULT_LANGUAGE,
        "name": (name or "").strip(),
        "phone": (phone or "").strip(),
        "requirement": (requirement or "").strip(),
        "preferred_slot": (preferred_slot or "").strip(),
        "notes": (notes or "").strip(),
        "created_at": created_at or db.utc_now_iso(),
        "source": source,
    }
    if score is not None:
        payload["score"] = _normalize_lead_score(score)
    if summary is not None:
        payload["summary"] = str(summary).strip()
    if client_id:
        payload["client_id"] = client_id
    if is_test:
        payload["is_test"] = True
    return payload


def format_lead(
    *,
    name: str,
    phone: str,
    requirement: str,
    preferred_slot: str,
    notes: str = "",
    niche: str = DEFAULT_NICHE_ID,
    business_name: str | None = None,
    language: str = DEFAULT_LANGUAGE,
    lead_id: str | None = None,
    call_id: str | None = None,
    created_at: str | None = None,
    source: str = "ai_voice_agent",
) -> dict[str, Any]:
    """Backwards-compatible alias for ``build_lead_webhook_payload``."""
    return build_lead_webhook_payload(
        lead_id=lead_id,
        call_id=call_id,
        niche=niche,
        business_name=business_name,
        language=language,
        name=name,
        phone=phone,
        requirement=requirement,
        preferred_slot=preferred_slot,
        notes=notes,
        created_at=created_at,
        source=source,
    )


async def _post_json_with_retry(
    url: str,
    payload: dict[str, Any],
    *,
    secret: str = "",
    timeout: float = DEFAULT_WEBHOOK_TIMEOUT_SEC,
    retries: int = DEFAULT_WEBHOOK_RETRIES,
) -> dict[str, Any]:
    """POST JSON payload with optional HMAC signature and retry on network/5xx error."""
    body_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "User-Agent": "ai-voice-agent-webhook/1.0",
    }
    if secret:
        headers["X-Webhook-Signature"] = compute_signature(body_bytes, secret)

    max_attempts = max(1, 1 + int(retries))
    started = time.perf_counter()
    last_status_code: int | None = None
    last_response_text = ""
    last_error: str | None = None
    attempts = 0

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                async with client.stream("POST", url, content=body_bytes, headers=headers) as resp:
                    last_status_code = resp.status_code
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        if not chunk:
                            continue
                        remaining = _MAX_RESPONSE_BYTES - total
                        if remaining <= 0:
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= _MAX_RESPONSE_BYTES:
                            break
                    raw_bytes = b"".join(chunks)
                    encoding = resp.encoding or "utf-8"
                    try:
                        body_text = raw_bytes.decode(encoding, errors="replace")
                    except LookupError:
                        body_text = raw_bytes.decode("utf-8", errors="replace")
                    last_response_text = _truncate(body_text)

                if 200 <= last_status_code < 300:
                    latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
                    return {
                        "sent": True,
                        "status_code": last_status_code,
                        "response": last_response_text,
                        "error": None,
                        "attempts": attempts,
                        "latency_ms": latency_ms,
                    }

                last_error = f"HTTP {last_status_code}"
                should_retry = 500 <= last_status_code < 600 and attempt < max_attempts
                if should_retry:
                    logger.warning(
                        "Webhook attempt {}/{} returned {} — retrying ({})",
                        attempt,
                        max_attempts,
                        last_status_code,
                        url,
                    )
                    await asyncio.sleep(_RETRY_BACKOFF_SEC)
                    continue

                latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
                return {
                    "sent": False,
                    "status_code": last_status_code,
                    "response": last_response_text,
                    "error": last_error,
                    "attempts": attempts,
                    "latency_ms": latency_ms,
                }
            except httpx.RequestError as exc:
                last_status_code = None
                last_error = f"{type(exc).__name__}: {exc}"
                last_response_text = _truncate(last_error)
                if attempt < max_attempts:
                    logger.warning(
                        "Webhook attempt {}/{} network error ({}) — retrying ({})",
                        attempt,
                        max_attempts,
                        last_error,
                        url,
                    )
                    await asyncio.sleep(_RETRY_BACKOFF_SEC)
                    continue

                latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
                return {
                    "sent": False,
                    "status_code": None,
                    "response": last_response_text,
                    "error": last_error,
                    "attempts": attempts,
                    "latency_ms": latency_ms,
                }

    latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
    return {
        "sent": False,
        "status_code": last_status_code,
        "response": last_response_text,
        "error": last_error or "unknown_error",
        "attempts": attempts,
        "latency_ms": latency_ms,
    }


async def deliver_lead_webhook(
    lead: dict[str, Any],
    *,
    timeout: float | None = None,
    retries: int = DEFAULT_WEBHOOK_RETRIES,
    request_origin: str | None = None,
) -> dict[str, Any]:
    """Deliver a persisted lead record to the configured CRM webhook and update DB.

    When ``lead["client_id"]`` references a client with its own non-empty
    ``webhook_url``, sends the Phase 2A ``lead.created`` payload (including
    ``whatsapp_text``) with a 6-second timeout and 1 retry on 5xx/network error.
    Otherwise falls back to the legacy global CRM webhook payload and settings.

    ``request_origin`` (e.g. ``https://app.example.com``) lets the SSRF guard
    recognise the sanctioned internal test receiver when the configured URL
    points back at this same deployment.
    """
    lead_id = str(lead.get("id") or "")
    client_id = (lead.get("client_id") or "").strip().lower() or None
    client_row, client_url = _resolve_client_webhook_target(client_id)

    if client_row is not None and client_url:
        url, secret = client_url, ""
        effective_timeout = CLIENT_WEBHOOK_TIMEOUT_SEC if timeout is None else timeout
        payload = build_client_webhook_payload(
            lead,
            client_slug=client_row["slug"],
            business_name=str(client_row.get("business_name") or lead.get("business_name") or ""),
            event="lead.created",
        )
    else:
        url, secret = resolve_webhook_config(client_id=None)
        effective_timeout = DEFAULT_WEBHOOK_TIMEOUT_SEC if timeout is None else timeout
        payload = build_lead_webhook_payload(
            lead_id=lead_id,
            call_id=lead.get("call_id"),
            niche=str(lead.get("niche") or DEFAULT_NICHE_ID),
            business_name=lead.get("business_name"),
            language=str(lead.get("language") or DEFAULT_LANGUAGE),
            name=str(lead.get("name") or ""),
            phone=str(lead.get("phone") or ""),
            requirement=str(lead.get("requirement") or ""),
            preferred_slot=str(lead.get("preferred_slot") or ""),
            notes=str(lead.get("notes") or ""),
            score=lead.get("score"),
            summary=lead.get("summary"),
            created_at=lead.get("created_at"),
            source="ai_voice_agent",
            client_id=client_id,
        )

    if not url:
        if lead_id:
            try:
                db.update_lead_webhook(
                    lead_id,
                    webhook_status="not_configured",
                    webhook_http_code=None,
                    webhook_response="webhook_url not configured",
                )
            except Exception:
                logger.exception("Failed updating lead webhook_status=not_configured for {}", lead_id)
        logger.warning(
            "CRM webhook URL not configured — lead saved locally only: {}",
            lead_id or lead.get("name") or payload.get("lead", {}).get("name", ""),
        )
        return {
            "sent": False,
            "webhook_status": "not_configured",
            "status_code": None,
            "response": "webhook_url not configured",
            "error": "no_webhook_url",
            "attempts": 0,
            "latency_ms": 0.0,
            "payload": payload,
        }

    # SSRF guard re-validated at delivery time (URL may have been saved earlier
    # or an attacker may have changed it since; DNS-rebinding-safe).
    url_ok, url_reason = security.validate_outbound_webhook_url(url, request_origin=request_origin)
    if not url_ok:
        if lead_id:
            try:
                db.update_lead_webhook(
                    lead_id,
                    webhook_status="failed",
                    webhook_http_code=None,
                    webhook_response=url_reason,
                )
            except Exception:
                logger.exception("Failed updating lead {} after SSRF block", lead_id)
        logger.warning("CRM webhook URL blocked by SSRF guard: {} — {}", url, url_reason)
        return {
            "sent": False,
            "webhook_status": "failed",
            "status_code": None,
            "response": url_reason,
            "error": "ssrf_blocked",
            "attempts": 0,
            "latency_ms": 0.0,
            "payload": payload,
        }

    if lead_id:
        try:
            db.update_lead_webhook(
                lead_id,
                webhook_status="pending",
                webhook_http_code=None,
                webhook_response=None,
            )
        except Exception:
            logger.exception("Failed updating lead webhook_status=pending for {}", lead_id)

    try:
        internal_result = _deliver_internal_receiver(payload, secret=secret, url=url)
        if internal_result is not None:
            result = internal_result
        else:
            result = await _post_json_with_retry(
                url,
                payload,
                secret=secret,
                timeout=effective_timeout,
                retries=retries,
            )
    except Exception as exc:
        logger.exception("Unexpected webhook error for lead {}", lead_id)
        result = {
            "sent": False,
            "status_code": None,
            "response": _truncate(f"{type(exc).__name__}: {exc}"),
            "error": str(exc),
            "attempts": 1,
            "latency_ms": 0.0,
        }

    final_status = "sent" if result["sent"] else "failed"
    if lead_id:
        try:
            db.update_lead_webhook(
                lead_id,
                webhook_status=final_status,
                webhook_http_code=result.get("status_code"),
                webhook_response=result.get("response") or result.get("error"),
            )
        except Exception:
            logger.exception("Failed persisting webhook result for lead {}", lead_id)

    if result["sent"]:
        logger.info(
            "Lead webhook sent ({}) lead_id={} attempts={} latency={}ms",
            result.get("status_code"),
            lead_id,
            result.get("attempts"),
            result.get("latency_ms"),
        )
    else:
        logger.warning(
            "Lead webhook failed ({}) lead_id={} error={}",
            result.get("status_code"),
            lead_id,
            result.get("error"),
        )

    return {
        **result,
        "webhook_status": final_status,
        "payload": payload,
    }


def schedule_lead_webhook(
    lead: dict[str, Any],
    *,
    request_origin: str | None = None,
) -> tuple[str, asyncio.Task[dict[str, Any]] | None]:
    """Kick off async webhook delivery without blocking audio playback or HTTP responses.

    Returns ``(initial_webhook_status, task_or_none)``.

    ``request_origin`` is forwarded to the delivery task so the SSRF guard can
    recognise the sanctioned internal test-receiver URL.
    """
    lead_id = str(lead.get("id") or "")
    client_id = (lead.get("client_id") or "").strip().lower() or None
    url = resolve_webhook_url(client_id=client_id)
    if not url:
        if lead_id:
            try:
                db.update_lead_webhook(
                    lead_id,
                    webhook_status="not_configured",
                    webhook_http_code=None,
                    webhook_response="webhook_url not configured",
                )
            except Exception:
                logger.exception("Failed marking lead {} as not_configured", lead_id)
        return "not_configured", None

    if lead_id:
        try:
            db.update_lead_webhook(
                lead_id,
                webhook_status="pending",
                webhook_http_code=None,
                webhook_response=None,
            )
        except Exception:
            logger.exception("Failed marking lead {} as pending", lead_id)

    task = asyncio.create_task(deliver_lead_webhook(lead, request_origin=request_origin))
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)
    return "pending", task


async def send_client_test_webhook(
    client: dict[str, Any],
    *,
    timeout: float = CLIENT_WEBHOOK_TIMEOUT_SEC,
    retries: int = DEFAULT_WEBHOOK_RETRIES,
    request_origin: str | None = None,
) -> dict[str, Any]:
    """Send a sample ``event: "lead.test"`` payload to a client's ``webhook_url``."""
    url = (client.get("webhook_url") or "").strip()
    if not url:
        return {
            "ok": False,
            "status_code": None,
            "detail": "No webhook_url configured for this client.",
        }

    url_ok, url_reason = security.validate_outbound_webhook_url(url, request_origin=request_origin)
    if not url_ok:
        return {
            "ok": False,
            "status_code": None,
            "detail": f"Blocked by SSRF guard: {url_reason}",
        }

    sample_lead = {
        "id": f"test-lead-{uuid.uuid4().hex[:8]}",
        "name": "Rahul Sharma",
        "phone": "9876543210",
        "requirement": "Consultation (Test Webhook)",
        "preferred_slot": "Tomorrow 5:00 PM",
        "source": "website_widget_chat",
        "score": "hot",
        "summary": "Sample test inquiry for consultation tomorrow at 5:00 PM.",
        "created_at": db.utc_now_iso(),
    }
    payload = build_client_webhook_payload(
        sample_lead,
        client_slug=str(client["slug"]),
        business_name=str(client.get("business_name") or client["slug"]),
        event="lead.test",
    )

    internal_result = _deliver_internal_receiver(payload, secret="", url=url)
    if internal_result is not None:
        result = internal_result
    else:
        result = await _post_json_with_retry(
            url,
            payload,
            secret="",
            timeout=timeout,
            retries=retries,
        )

    ok = bool(result["sent"])
    if ok:
        detail = _truncate(result.get("response")) or "Test webhook delivered successfully."
    else:
        detail = _truncate(result.get("error") or result.get("response")) or "Webhook delivery failed."
    return {
        "ok": ok,
        "status_code": result.get("status_code"),
        "detail": detail,
    }


async def send_test_webhook(
    *,
    timeout: float = DEFAULT_WEBHOOK_TIMEOUT_SEC,
    retries: int = DEFAULT_WEBHOOK_RETRIES,
    request_origin: str | None = None,
) -> dict[str, Any]:
    """Send a realistic dummy sample lead (``is_test: true``) to the configured URL."""
    url, secret = resolve_webhook_config()
    if not url:
        return {
            "ok": False,
            "sent": False,
            "url": "",
            "status_code": None,
            "latency_ms": 0.0,
            "response_preview": "",
            "attempts": 0,
            "error": "webhook_url is not configured in settings or .env",
        }

    url_ok, url_reason = security.validate_outbound_webhook_url(url, request_origin=request_origin)
    if not url_ok:
        return {
            "ok": False,
            "sent": False,
            "url": url,
            "status_code": None,
            "latency_ms": 0.0,
            "response_preview": "",
            "attempts": 0,
            "error": f"webhook_url blocked by SSRF guard: {url_reason}",
        }

    pub = db.get_public_settings()
    niche_id = str(pub.get("default_niche") or DEFAULT_NICHE_ID)
    business_name = str(pub.get("default_business_name") or resolve_business_name(niche_id))
    language = str(pub.get("default_language") or DEFAULT_LANGUAGE)

    payload = build_lead_webhook_payload(
        lead_id=f"test-lead-{uuid.uuid4().hex[:8]}",
        call_id=f"test-call-{uuid.uuid4().hex[:8]}",
        niche=niche_id,
        business_name=business_name,
        language=language,
        name="Rahul Sharma",
        phone="9876543210",
        requirement="Consultation (Test Webhook)",
        preferred_slot="Tomorrow 5:00 PM",
        notes="Sample test payload triggered from /api/settings/webhook/test.",
        source="ai_voice_agent",
        is_test=True,
    )

    internal_result = _deliver_internal_receiver(payload, secret=secret, url=url)
    if internal_result is not None:
        result = internal_result
    else:
        result = await _post_json_with_retry(
            url,
            payload,
            secret=secret,
            timeout=timeout,
            retries=retries,
        )
    return {
        "ok": bool(result["sent"]),
        "sent": bool(result["sent"]),
        "url": url,
        "status_code": result.get("status_code"),
        "latency_ms": result.get("latency_ms", 0.0),
        "response_preview": _truncate(result.get("response")),
        "attempts": result.get("attempts", 0),
        "error": result.get("error"),
    }


async def push_lead(
    *,
    name: str,
    phone: str,
    requirement: str,
    preferred_slot: str,
    notes: str = "",
    niche: str = DEFAULT_NICHE_ID,
    business_name: str | None = None,
    language: str = DEFAULT_LANGUAGE,
    lead_id: str | None = None,
    call_id: str | None = None,
    source: str = "ai_voice_agent",
    timeout: float = DEFAULT_WEBHOOK_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Backwards-compatible direct webhook delivery helper."""
    payload = build_lead_webhook_payload(
        lead_id=lead_id,
        call_id=call_id,
        niche=niche,
        business_name=business_name,
        language=language,
        name=name,
        phone=phone,
        requirement=requirement,
        preferred_slot=preferred_slot,
        notes=notes,
        source=source,
    )
    url, secret = resolve_webhook_config()
    if not url:
        logger.warning("CRM webhook URL not set — lead not delivered: {}", payload)
        return {
            "sent": False,
            "payload": payload,
            "status_code": None,
            "error": "no_webhook_url",
            "response": "webhook_url not configured",
        }
    result = await _post_json_with_retry(
        url,
        payload,
        secret=secret,
        timeout=timeout,
        retries=DEFAULT_WEBHOOK_RETRIES,
    )
    return {
        "sent": bool(result["sent"]),
        "payload": payload,
        "status_code": result.get("status_code"),
        "error": result.get("error"),
        "response": result.get("response"),
    }


__all__ = [
    "CLIENT_WEBHOOK_TIMEOUT_SEC",
    "build_client_webhook_payload",
    "build_lead_webhook_payload",
    "build_whatsapp_lead_text",
    "compute_signature",
    "deliver_lead_webhook",
    "format_lead",
    "push_lead",
    "register_inprocess_receiver_handler",
    "resolve_webhook_config",
    "resolve_webhook_url",
    "schedule_lead_webhook",
    "send_client_test_webhook",
    "send_test_webhook",
]
