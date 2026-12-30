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
import sys
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Literal
from urllib.parse import urlparse

import pipecat
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketException
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from loguru import logger
from pydantic import BaseModel, Field

from app import db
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
    resolve_webhook_config,
    resolve_webhook_url,
    schedule_lead_webhook,
    send_test_webhook,
)

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
_WEBHOOK_RECEIVER_LOGS: deque[dict[str, Any]] = deque(maxlen=10)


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
    yield


app = FastAPI(
    title="Multi-Niche Hinglish AI Voice Agent",
    version="0.2.0",
    description="Self-hosted multi-niche Hinglish voice-calling agent (Pipecat).",
    lifespan=_lifespan,
)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
@app.get("/health")
async def health() -> dict[str, Any]:
    """Report system status and which provider keys are present.

    Only *booleans* are returned — no raw key material ever leaves the server.
    """
    s = get_settings()
    return {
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


# ---------------------------------------------------------------------------
# Niches registry
# ---------------------------------------------------------------------------
@app.get("/api/niches")
async def api_niches() -> list[dict[str, Any]]:
    """Return all ready-to-demo business niches for the live switcher."""
    return list_niches()


# ---------------------------------------------------------------------------
# Text chat test (zero voice-API cost)
# ---------------------------------------------------------------------------
class TestChatRequest(BaseModel):
    message: str = Field(description="Caller utterance, in Hinglish/English.", min_length=1)
    history: list[dict[str, str]] = Field(
        default_factory=list,
        description="Optional prior turns as {'role':'user'|'assistant','content':...}.",
    )
    provider: str | None = Field(
        default=None,
        description="Override LLM provider for this test ('gemini'|'openai'). Defaults to config.",
    )
    niche: str | None = Field(
        default=DEFAULT_NICHE_ID,
        description="Business niche id (default: 'skin_hair').",
    )
    business_name: str | None = Field(
        default=None,
        description="Optional live demo override for the active business name.",
    )
    language: str | None = Field(
        default=DEFAULT_LANGUAGE,
        description="Conversation language code ('hi-IN', 'mr-IN', or 'en-IN').",
    )
    call_id: str | None = Field(
        default=None,
        description="Optional existing text call ID to continue logging turns into.",
    )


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
async def test_chat(req: TestChatRequest) -> JSONResponse:
    """Test the native-script LLM prompt + lead-JSON extraction via text.

    Uses only the LLM (Gemini or OpenAI) — no STT/TTS — so it costs nothing on
    the voice providers while you tune prompts. Logs the call and transcript in
    SQLite; if ``save_lead`` fires, persists the lead, links ``calls.lead_id``,
    and triggers the async CRM webhook sync.
    """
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

    call_id: str | None = None
    try:
        requested_call_id = (req.call_id or "").strip() or None
        if requested_call_id and db.call_exists(requested_call_id):
            call_id = requested_call_id
        else:
            seeded_transcript: list[dict[str, Any]] = []
            now_ts = db.utc_now_iso()
            for item in req.history:
                content = (item.get("content") or "").strip()
                if not content:
                    continue
                role = "assistant" if item.get("role") in {"assistant", "model"} else "user"
                seeded_transcript.append({"role": role, "text": content, "ts": now_ts})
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
                req.history,
                niche_id=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
            )
        else:
            out = await _test_chat_openai(
                s,
                req.message,
                req.history,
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
                initial_status, _ = schedule_lead_webhook(lead_record)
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
    """
    await websocket.accept()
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


# ---------------------------------------------------------------------------
# SaaS Dashboard, Calls, Leads, Settings & Webhook REST APIs
# ---------------------------------------------------------------------------
class LeadStatusUpdateRequest(BaseModel):
    lead_status: Literal["new", "contacted", "converted"]


class SettingsUpdateRequest(BaseModel):
    webhook_url: str | None = None
    webhook_secret: str | None = None
    clear_webhook_secret: bool = False
    default_business_name: str | None = None
    default_niche: str | None = None
    default_language: str | None = None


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
    "lead_status",
    "webhook_status",
    "webhook_http_code",
    "webhook_response",
    "created_at",
)


@app.get("/api/dashboard/stats")
async def api_dashboard_stats() -> dict[str, Any]:
    """Return aggregate KPIs and niche-wise breakdown."""
    return db.get_dashboard_stats()


@app.get("/api/calls")
async def api_list_calls(
    niche: str | None = Query(default=None),
    channel: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
) -> list[dict[str, Any]]:
    """Return recent calls (newest first) with optional filtering."""
    return db.list_calls(niche=niche, channel=channel, search=search, limit=limit)


@app.get("/api/calls/{call_id}")
async def api_get_call(call_id: str) -> dict[str, Any]:
    """Return full call details including parsed transcript and linked lead."""
    call = db.get_call(call_id)
    if call is None:
        raise HTTPException(status_code=404, detail="Call not found")
    return call


@app.get("/api/leads/export.csv")
async def api_export_leads_csv() -> StreamingResponse:
    """Download all captured leads as CSV."""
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
    niche: str | None = Query(default=None),
    webhook_status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    """Return filtered leads list (newest first)."""
    return db.list_leads(
        niche=niche,
        webhook_status=webhook_status,
        search=search,
        limit=limit,
    )


@app.patch("/api/leads/{lead_id}")
async def api_update_lead(lead_id: str, req: LeadStatusUpdateRequest) -> dict[str, Any]:
    """Update a lead's workflow status (new / contacted / converted)."""
    updated = db.update_lead_status(lead_id, req.lead_status)
    if updated is None:
        raise HTTPException(status_code=404, detail="Lead not found")
    return updated


@app.post("/api/leads/{lead_id}/retry-webhook")
async def api_retry_lead_webhook(lead_id: str) -> dict[str, Any]:
    """Re-fire the CRM webhook for a lead and return updated delivery state."""
    lead = db.get_lead(lead_id)
    if lead is None:
        raise HTTPException(status_code=404, detail="Lead not found")
    result = await deliver_lead_webhook(lead)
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
async def api_get_settings() -> dict[str, Any]:
    """Read runtime settings (never returns raw ``webhook_secret``)."""
    return db.get_public_settings()


@app.post("/api/settings")
async def api_update_settings(req: SettingsUpdateRequest) -> dict[str, Any]:
    """Update webhook URL, optional secret, and default business settings."""
    updates: dict[str, str] = {}

    if req.webhook_url is not None:
        url = req.webhook_url.strip()
        if url:
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise HTTPException(
                    status_code=400,
                    detail="webhook_url must be empty or a valid http:// / https:// URL",
                )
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
async def api_test_webhook() -> dict[str, Any]:
    """Fire a dummy test webhook to the configured URL and report outcome."""
    return await send_test_webhook()


@app.post("/api/webhook/test-receiver")
async def api_webhook_test_receiver(request: Request) -> dict[str, Any]:
    """Built-in local echo endpoint for verifying end-to-end webhook sync."""
    raw_body = await request.body()
    try:
        payload: Any = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = {"raw": raw_body.decode("utf-8", errors="replace")}

    sig_header = (request.headers.get("x-webhook-signature") or "").strip()
    _, secret = resolve_webhook_config()
    sig_valid: bool | None = None
    if secret and sig_header:
        expected = compute_signature(raw_body, secret)
        sig_valid = hmac.compare_digest(expected, sig_header)

    entry = {
        "received_at": db.utc_now_iso(),
        "signature_present": bool(sig_header),
        "signature_valid": sig_valid,
        "content_type": request.headers.get("content-type", ""),
        "payload": payload,
    }
    _WEBHOOK_RECEIVER_LOGS.appendleft(entry)
    logger.info(
        "Test webhook receiver logged event={} lead_id={} sig_present={} sig_valid={}",
        payload.get("event") if isinstance(payload, dict) else None,
        payload.get("lead_id") if isinstance(payload, dict) else None,
        entry["signature_present"],
        entry["signature_valid"],
    )
    return {"received": True, "ok": True}


@app.get("/api/webhook/test-receiver/logs")
async def api_webhook_test_receiver_logs() -> dict[str, Any]:
    """Return the last 10 webhook payloads received by the built-in echo endpoint."""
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
    """
    s = get_settings()
    secret = (s.sarvam_inbound_secret or "").strip()
    if secret and not _sarvam_inbound_authenticated(request, secret):
        return JSONResponse(
            status_code=401,
            content={"ok": False, "error": "Unauthorized: missing or invalid webhook secret"},
        )

    try:
        raw_body = await request.body()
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
    webhook_status, _ = schedule_lead_webhook(lead_record)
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
# ---------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
async def root() -> FileResponse:
    return FileResponse(_STATIC_DIR / "index.html")


@app.get("/dev", include_in_schema=False)
async def dev_console() -> FileResponse:
    return FileResponse(_STATIC_DIR / "dev.html")


@app.get("/widget", include_in_schema=False)
async def widget_ui() -> FileResponse:
    return FileResponse(_STATIC_DIR / "widget.html")
