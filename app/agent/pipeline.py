"""Real-time voice pipeline for the Hinglish dental-clinic agent.

Wiring (all APIs verified against installed pipecat-ai 1.19.0):

    FastAPI WebsocketTransport (input: browser mic / Plivo media in Prompt 2)
        -> STT   (Sarvam Realtime websocket  |  Deepgram fallback, via config)
        -> LLM   (Gemini Flash               |  OpenAI GPT-4o-mini, via config)
        -> TTS   (Sarvam Bulbul, interruptible websocket)
        -> FastAPI WebsocketTransport (output)

Interruptions / turn-taking
---------------------------
In pipecat 1.19.0 the Silero VAD analyzer is attached to the user-side LLM
aggregator (``LLMUserAggregatorParams.vad_analyzer``) instead of a separate
VADProcessor. It detects the caller starting to talk, cancels the in-flight
LLM+TTS output, and cleanly barge-ins (the TTS service is interruptible).

Lead capture
------------
``save_lead`` is a pipecat "direct function" tool (async, first param named
``params``). Listing it in ``LLMContext(tools=[save_lead])`` auto-registers
the handler with the LLM service — no separate ``register_function`` step in
1.19.0. Every argument has a default so the LLM may omit fields it doesn't
know (they arrive as empty strings; we never invent data).

Prompt 2 (Plivo): swap ``RawPCMWebSocketSerializer`` for the bundled
``pipecat.serializers.plivo.PlivoFrameSerializer`` and set
``AUDIO_SAMPLE_RATE=8000`` in .env — everything else stays the same.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

from loguru import logger
from starlette.websockets import WebSocket

from pipecat.audio.vad.silero import SileroVADAnalyzer
from pipecat.audio.vad.vad_analyzer import VADParams
from pipecat.frames.frames import (
    Frame,
    InterruptionFrame,
    LLMFullResponseEndFrame,
    LLMTextFrame,
    OutputTransportMessageUrgentFrame,
    TTSSpeakFrame,
)
from pipecat.pipeline.pipeline import Pipeline
from pipecat.pipeline.worker import PipelineParams, PipelineWorker
from pipecat.processors.aggregators.llm_context import LLMContext
from pipecat.processors.aggregators.llm_response_universal import (
    LLMContextAggregatorPair,
    LLMUserAggregatorParams,
)
from pipecat.processors.frame_processor import FrameDirection, FrameProcessor
from pipecat.services.deepgram.stt import DeepgramSTTService, DeepgramSTTSettings
from pipecat.services.google.llm import GoogleLLMService, GoogleLLMSettings
from pipecat.services.llm_service import FunctionCallParams
from pipecat.services.openai.base_llm import OpenAILLMSettings
from pipecat.services.openai.llm import OpenAILLMService
from pipecat.services.sarvam.stt import SarvamRealtimeSTTService, SarvamRealtimeSTTSettings
from pipecat.services.sarvam.tts import SarvamTTSService, language_to_sarvam_language
from pipecat.transcriptions.language import Language
from pipecat.transports.websocket.fastapi import (
    FastAPIWebsocketParams,
    FastAPIWebsocketTransport,
)
from pipecat.turns.user_mute import MuteUntilFirstBotCompleteUserMuteStrategy
from pipecat.workers.runner import WorkerRunner

from app import db
from app.lead_scoring import score_lead, score_lead_fallback
from app.agent.browser_ws import RawPCMWebSocketSerializer
from app.agent.niches import (
    DEFAULT_LANGUAGE,
    DEFAULT_NICHE_ID,
    get_niche,
    normalize_language,
    resolve_business_name,
)
from app.agent.prompt import build_greeting, build_system_prompt, build_wrap_up_nudge
from app.config import get_settings
from app.webhooks.lead_sync import (
    build_lead_webhook_payload,
    schedule_lead_webhook,
)

__all__ = [
    "save_lead",
    "make_save_lead_tool",
    "build_voice_services",
    "start_voice_session",
    "start_session_cap_timer",
    "stop_voice_session",
]


def start_session_cap_timer(
    cap_sec: int | None,
    warn_at: int | None,
    *,
    on_wrap_up,
    on_session_ended,
    on_cap_hit,
) -> "asyncio.Task | None":
    """Start a server-side asyncio timer that enforces the strict session cap.

    This is the *single source of truth* for the 90-second (or configured)
    hard cap. It is extracted into a module-level, hook-injected coroutine so
    it is trivially unit-testable with a short ``cap_sec`` override (e.g. 2s):

      * after ``warn_at`` seconds it fires ``on_wrap_up`` (a gentle spoken
        nudge + a ``wrap_up`` JSON event);
      * at ``cap_sec`` seconds it fires ``on_session_ended`` (a
        ``session_ended`` JSON event with ``reason="time_limit"``) and then
        ``on_cap_hit`` (which cancels the pipeline so zero extra API billing
        occurs).

    Returns the ``asyncio.Task`` running the timer (or ``None`` when no cap or
    warning is configured — no timer is started).
    """
    if cap_sec is None and warn_at is None:
        return None

    async def _run() -> None:
        try:
            if warn_at is not None and warn_at > 0:
                await asyncio.sleep(warn_at)
                try:
                    await on_wrap_up()
                except Exception:
                    logger.exception("Session-cap wrap-up hook failed")
            if cap_sec is not None and cap_sec > 0:
                remaining = max(0, cap_sec - (warn_at or 0))
                if remaining > 0:
                    await asyncio.sleep(remaining)
                try:
                    await on_session_ended()
                except Exception:
                    logger.exception("Session-cap end event failed to push")
                try:
                    result = on_cap_hit()
                    if inspect.isawaitable(result):
                        await result
                except Exception:
                    logger.exception("Session-cap teardown hook failed")
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Session cap timer raised unexpectedly")

    return asyncio.create_task(_run())


# ---------------------------------------------------------------------------
# LLM tool: capture the lead (pipecat "direct function" tool)
# ---------------------------------------------------------------------------
def make_save_lead_tool(
    niche_id: str,
    business_name: str,
    *,
    call_id: str | None = None,
    language: str = DEFAULT_LANGUAGE,
    source: str = "voice",
    client_id: str | None = None,
    on_lead=None,
):
    """Create a session-scoped ``save_lead`` tool stamped with niche & business.

    ``on_lead`` (optional coroutine) is called with the persisted lead record
    after the webhook is scheduled — used to push a live ``lead`` event to the
    browser UI (the public widget cannot poll the auth-protected /api/leads).
    """
    resolved_niche = get_niche(niche_id)["id"]
    resolved_business = resolve_business_name(resolved_niche, business_name)
    resolved_language = normalize_language(language)

    async def save_lead(
        params: FunctionCallParams,
        *,
        niche: str = resolved_niche,
        business_name: str = resolved_business,
        name: str = "",
        phone: str = "",
        requirement: str = "",
        preferred_slot: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Capture a qualified lead, persist it to SQLite, and trigger async CRM sync.

        Call this ONCE, when the caller has confirmed enough detail to proceed
        (ideally name + requirement + preferred_slot). Leave unknown fields empty
        — never invent data or phone numbers.

        Args:
            params: Pipecat function-call context (injected automatically).
            niche: Active business niche id.
            business_name: Active business name for this session.
            name: Caller's name as spoken on the call.
            phone: Caller's phone number, or "" if not shared.
            requirement: Requested service, treatment, property, solar/interior need, or loan/card product.
            preferred_slot: Preferred day+time for appointment, site visit, survey, or callback.
            notes: Niche-specific details (budget, area, monthly bill, roof type, income, city, prior treatment).
        """
        lead_record: dict[str, Any] | None = None
        initial_status = "not_configured"
        lead_score = "warm"
        lead_summary = ""
        try:
            transcript_text = db.get_call_transcript_text(call_id)
            fallback = score_lead_fallback(
                name=name,
                phone=phone,
                requirement=requirement,
                preferred_slot=preferred_slot,
                notes=notes,
                transcript=transcript_text,
                niche=resolved_niche,
            )
            lead_score = fallback["score"]
            lead_summary = fallback["summary"]
            lead_record = db.save_lead(
                call_id=call_id,
                niche=resolved_niche,
                business_name=resolved_business,
                language=resolved_language,
                name=name,
                phone=phone,
                requirement=requirement,
                preferred_slot=preferred_slot,
                notes=notes,
                transcript=transcript_text,
                score=lead_score,
                summary=lead_summary,
                source=source,
                client_id=client_id,
                webhook_status="not_configured",
            )
            if get_settings().gemini_configured:
                scored = await score_lead(
                    name=name,
                    phone=phone,
                    requirement=requirement,
                    preferred_slot=preferred_slot,
                    notes=notes,
                    transcript=transcript_text,
                    niche=resolved_niche,
                )
                lead_score = scored["score"]
                lead_summary = scored["summary"]
                updated = db.update_lead(
                    lead_record["id"],
                    {"score": lead_score, "summary": lead_summary},
                )
                if updated is not None:
                    lead_record = updated
            initial_status, _ = schedule_lead_webhook(lead_record)
            lead_record["webhook_status"] = initial_status
        except Exception:
            logger.exception("save_lead persistence/webhook scheduling failed")

        # Live-notify the UI of the captured lead (public widget path).
        if on_lead is not None and lead_record is not None:
            try:
                result = on_lead(lead_record)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception("save_lead on_lead callback failed")

        payload = build_lead_webhook_payload(
            lead_id=lead_record["id"] if lead_record else "",
            call_id=call_id,
            niche=resolved_niche,
            business_name=resolved_business,
            language=resolved_language,
            name=name,
            phone=phone,
            requirement=requirement,
            preferred_slot=preferred_slot,
            notes=notes,
            score=lead_score,
            summary=lead_summary,
            created_at=lead_record["created_at"] if lead_record else None,
        )
        logger.info(
            "save_lead -> call_id={} lead_id={} niche={} business={} source={} webhook_status={}",
            call_id,
            lead_record["id"] if lead_record else None,
            resolved_niche,
            resolved_business,
            source,
            initial_status,
        )
        return {
            "captured": True,
            "lead_id": lead_record["id"] if lead_record else None,
            "webhook_status": initial_status,
            "crm_queued": initial_status == "pending",
            "lead": payload,
        }

    return save_lead


async def save_lead(
    params: FunctionCallParams,
    *,
    niche: str = DEFAULT_NICHE_ID,
    business_name: str = "",
    name: str = "",
    phone: str = "",
    requirement: str = "",
    preferred_slot: str = "",
    notes: str = "",
) -> dict[str, Any]:
    """Capture a qualified lead, persist it to SQLite, and trigger async CRM sync.

    Args:
        params: Pipecat function-call context (injected automatically).
        niche: Active business niche id.
        business_name: Active business name for this session.
        name: Caller's name as spoken on the call.
        phone: Caller's phone number, or "" if not shared.
        requirement: Requested service, treatment, property, solar/interior need, or loan/card product.
        preferred_slot: Preferred day+time for appointment, site visit, survey, or callback.
        notes: Niche-specific details (budget, area, monthly bill, roof type, income, city, prior treatment).
    """
    resolved_niche = get_niche(niche)["id"]
    resolved_business = resolve_business_name(resolved_niche, business_name)
    lead_record: dict[str, Any] | None = None
    initial_status = "not_configured"
    lead_score = "warm"
    lead_summary = ""
    try:
        fallback = score_lead_fallback(
            name=name,
            phone=phone,
            requirement=requirement,
            preferred_slot=preferred_slot,
            notes=notes,
            niche=resolved_niche,
        )
        lead_score = fallback["score"]
        lead_summary = fallback["summary"]
        lead_record = db.save_lead(
            call_id=None,
            niche=resolved_niche,
            business_name=resolved_business,
            language=DEFAULT_LANGUAGE,
            name=name,
            phone=phone,
            requirement=requirement,
            preferred_slot=preferred_slot,
            notes=notes,
            score=lead_score,
            summary=lead_summary,
            webhook_status="not_configured",
        )
        if get_settings().gemini_configured:
            scored = await score_lead(
                name=name,
                phone=phone,
                requirement=requirement,
                preferred_slot=preferred_slot,
                notes=notes,
                niche=resolved_niche,
            )
            lead_score = scored["score"]
            lead_summary = scored["summary"]
            updated = db.update_lead(
                lead_record["id"],
                {"score": lead_score, "summary": lead_summary},
            )
            if updated is not None:
                lead_record = updated
        initial_status, _ = schedule_lead_webhook(lead_record)
    except Exception:
        logger.exception("save_lead persistence/webhook scheduling failed")

    payload = build_lead_webhook_payload(
        lead_id=lead_record["id"] if lead_record else "",
        call_id=None,
        niche=resolved_niche,
        business_name=resolved_business,
        language=DEFAULT_LANGUAGE,
        name=name,
        phone=phone,
        requirement=requirement,
        preferred_slot=preferred_slot,
        notes=notes,
        score=lead_score,
        summary=lead_summary,
        created_at=lead_record["created_at"] if lead_record else None,
    )
    logger.info(
        "save_lead -> lead_id={} niche={} business={} webhook_status={}",
        lead_record["id"] if lead_record else None,
        resolved_niche,
        resolved_business,
        initial_status,
    )
    return {
        "captured": True,
        "lead_id": lead_record["id"] if lead_record else None,
        "webhook_status": initial_status,
        "crm_queued": initial_status == "pending",
        "lead": payload,
    }


# ---------------------------------------------------------------------------
# Service builders (config-driven)
# ---------------------------------------------------------------------------
def _build_llm(
    *,
    niche_id: str = DEFAULT_NICHE_ID,
    business_name: str | None = None,
    language: str = DEFAULT_LANGUAGE,
    custom_system_prompt: str | None = None,
    live_data: str | None = None,
) -> GoogleLLMService | OpenAILLMService:
    s = get_settings()
    resolved_language = normalize_language(language)
    prompt = build_system_prompt(
        niche_id=niche_id,
        business_name=business_name,
        language=resolved_language,
        custom_system_prompt=custom_system_prompt,
        live_data=live_data,
    )
    if s.llm_provider == "gemini":
        if not s.gemini_configured:
            raise RuntimeError("GEMINI_API_KEY missing — add it to .env to run the LLM.")
        return GoogleLLMService(
            api_key=s.gemini_api_key,
            settings=GoogleLLMSettings(
                model=s.gemini_model,
                temperature=0.7,
                system_instruction=prompt,
            ),
        )
    if not s.openai_configured:
        raise RuntimeError("OPENAI_API_KEY missing — add it to .env to run the LLM.")
    return OpenAILLMService(
        api_key=s.openai_api_key,
        settings=OpenAILLMSettings(
            model=s.openai_model,
            temperature=0.7,
            system_instruction=prompt,
        ),
    )


def _resolve_language_enum(code: str | None) -> Language:
    """Resolve a validated language code ('hi-IN', 'mr-IN', 'en-IN') to Language enum."""
    return Language(normalize_language(code))


def _resolve_tts_language(code: str | None) -> str:
    """Convert codes like 'hi-IN'/'mr-IN'/'en-IN' (or 'hi') into Sarvam TTS codes."""
    lang = _resolve_language_enum(code)
    return language_to_sarvam_language(lang)


def _build_stt(
    *,
    language: str = DEFAULT_LANGUAGE,
) -> SarvamRealtimeSTTService | DeepgramSTTService:
    s = get_settings()
    resolved_language = normalize_language(language)
    if s.stt_provider == "deepgram":
        if not s.deepgram_configured:
            raise RuntimeError("DEEPGRAM_API_KEY missing — add it to .env (fallback STT).")
        dg_lang = {"hi-IN": "hi", "mr-IN": "mr", "en-IN": "en-IN"}.get(
            resolved_language, s.deepgram_language
        )
        return DeepgramSTTService(
            api_key=s.deepgram_api_key,
            sample_rate=s.audio_sample_rate,
            settings=DeepgramSTTSettings(
                model=s.deepgram_model,
                language=dg_lang,
            ),
        )
    if not s.sarvam_configured:
        raise RuntimeError("SARVAM_API_KEY missing — add it to .env to run Sarvam STT.")
    return SarvamRealtimeSTTService(
        api_key=s.sarvam_api_key,
        sample_rate=s.audio_sample_rate,
        settings=SarvamRealtimeSTTSettings(
            model=s.sarvam_stt_model,
            # Pipecat 1.19.0 maps Language.HI_IN / MR_IN / EN_IN to Sarvam's
            # query param language_code ('hi-IN' / 'mr-IN' / 'en-IN').
            language=_resolve_language_enum(resolved_language),
            stream_type="fast",  # lowest-latency cadence for phone calls
            # Sarvam server-side VAD defaults to 1000 ms; align with Silero stop_secs.
            silence_duration_ms=550,
        ),
    )


def _build_tts(
    *,
    speaker: str | None = None,
    pace: float | None = None,
    language: str = DEFAULT_LANGUAGE,
) -> SarvamTTSService:
    s = get_settings()
    if not s.sarvam_configured:
        raise RuntimeError("SARVAM_API_KEY missing — add it to .env to run Sarvam Bulbul TTS.")
    resolved_speaker = speaker or s.sarvam_tts_speaker
    resolved_pace = s.sarvam_tts_pace if pace is None else pace
    lang_enum = _resolve_language_enum(language)
    return SarvamTTSService(
        api_key=s.sarvam_api_key,
        sample_rate=s.audio_sample_rate,
        settings=SarvamTTSService.Settings(
            model=s.tts_model,
            voice=resolved_speaker,
            # Pipecat 1.19.0 aliases `target_language_code` -> `language` and
            # serializes it as `data.target_language_code` ('hi-IN'/'mr-IN'/'en-IN').
            language=lang_enum,
            pace=resolved_pace,
        ),
    )


def build_voice_services(
    *,
    tts_speaker: str | None = None,
    tts_pace: float | None = None,
    niche_id: str = DEFAULT_NICHE_ID,
    business_name: str | None = None,
    language: str = DEFAULT_LANGUAGE,
    custom_system_prompt: str | None = None,
    live_data: str | None = None,
) -> tuple[SarvamRealtimeSTTService | DeepgramSTTService,
           GoogleLLMService | OpenAILLMService,
           SarvamTTSService]:
    """Instantiate STT + LLM + TTS from config (with optional session overrides).
    Raises with a clear message when the required API key for a provider is missing."""
    resolved_language = normalize_language(language)
    return (
        _build_stt(language=resolved_language),
        _build_llm(
            niche_id=niche_id,
            business_name=business_name,
            language=resolved_language,
            custom_system_prompt=custom_system_prompt,
            live_data=live_data,
        ),
        _build_tts(
            speaker=tts_speaker,
            pace=tts_pace,
            language=resolved_language,
        ),
    )


class _BotEventForwarder(FrameProcessor):
    """Forward bot spoken text & barge-in clear signals urgently to the UI.

    Placed between ``llm`` and ``tts`` because ``SarvamTTSService`` consumes
    ``TTSSpeakFrame`` (so the greeting text never reached the serializer) and
    queues ``TTSTextFrame`` behind paced audio. Emitting an urgent
    ``OutputTransportMessageUrgentFrame`` sends ``bot_say`` as the bot speaks.
    """

    def __init__(self, call_id: str | None = None) -> None:
        super().__init__()
        self._llm_buf: list[str] = []
        self._call_id = call_id

    def _log_assistant(self, text: str) -> None:
        if not self._call_id or not text:
            return
        try:
            db.append_call_message(self._call_id, "assistant", text)
        except Exception:
            logger.exception("Failed logging assistant transcript for call {}", self._call_id)

    async def process_frame(self, frame: Frame, direction: FrameDirection) -> None:
        await super().process_frame(frame, direction)

        if direction == FrameDirection.DOWNSTREAM:
            if isinstance(frame, TTSSpeakFrame) and frame.text.strip():
                spoken = frame.text.strip()
                self._log_assistant(spoken)
                await self.push_frame(
                    OutputTransportMessageUrgentFrame(
                        {"type": "bot_say", "text": spoken}
                    ),
                    direction,
                )
            elif isinstance(frame, LLMTextFrame) and not frame.skip_tts:
                self._llm_buf.append(frame.text)
            elif isinstance(frame, LLMFullResponseEndFrame):
                spoken = "".join(self._llm_buf).strip()
                self._llm_buf.clear()
                if spoken:
                    self._log_assistant(spoken)
                    await self.push_frame(
                        OutputTransportMessageUrgentFrame(
                            {"type": "bot_say", "text": spoken}
                        ),
                        direction,
                    )
            elif isinstance(frame, InterruptionFrame):
                self._llm_buf.clear()
                await self.push_frame(
                    OutputTransportMessageUrgentFrame({"type": "clear_audio"}),
                    direction,
                )

        await self.push_frame(frame, direction)


# ---------------------------------------------------------------------------
# Session runner (FastAPI websocket transport)
# ---------------------------------------------------------------------------
async def start_voice_session(
    websocket: WebSocket,
    *,
    tts_speaker: str | None = None,
    tts_pace: float | None = None,
    niche_id: str | None = None,
    business_name: str | None = None,
    language: str | None = None,
    call_id: str | None = None,
    lead_source: str = "voice",
    client_id: str | None = None,
    custom_system_prompt: str | None = None,
    live_data: str | None = None,
    max_session_seconds: int | None = None,
    wrap_up_seconds: int | None = None,
    on_lead=None,
) -> WorkerRunner:
    """Build the transport + pipeline for one /ws/voice session.

    Optional ``tts_speaker``, ``tts_pace``, ``niche_id``, ``business_name``,
    and ``language`` override the defaults for this session only (used by the
    browser console). Every session gets a fresh ``LLMContext`` so switching
    niches or languages never leaks prior conversation history.

    ``max_session_seconds`` + ``wrap_up_seconds`` implement the strict
    server-side call cap for public widget sessions: at ``wrap_up_seconds`` a
    polite wrap-up nudge is spoken + a JSON event is emitted; at
    ``max_session_seconds`` the pipeline is torn down so no extra API billing
    occurs. ``lead_source`` tags any captured lead (``website_widget`` etc.).
    """
    s = get_settings()
    resolved_speaker = tts_speaker or s.sarvam_tts_speaker
    resolved_pace = s.sarvam_tts_pace if tts_pace is None else tts_pace
    niche = get_niche(niche_id)
    resolved_niche_id = niche["id"]
    resolved_business = resolve_business_name(resolved_niche_id, business_name)
    resolved_language = normalize_language(language)
    cap_sec = int(max_session_seconds) if max_session_seconds and int(max_session_seconds) > 0 else None
    warn_at = int(wrap_up_seconds) if wrap_up_seconds and int(wrap_up_seconds) > 0 else None
    if cap_sec and (warn_at is None or warn_at >= cap_sec):
        # Default the gentle wrap-up to 12s before the hard cap.
        warn_at = max(5, cap_sec - 12)

    # Browser mic test uses raw-PCM + JSON events. For Plivo (Prompt 2), pass
    # PlivoFrameSerializer(params=InputParams(auto_hang_up=True, ...)) instead.
    serializer = RawPCMWebSocketSerializer(sample_rate=s.audio_sample_rate)

    transport = FastAPIWebsocketTransport(
        websocket,
        FastAPIWebsocketParams(
            audio_in_enabled=True,
            audio_in_sample_rate=s.audio_sample_rate,
            audio_out_enabled=True,
            audio_out_sample_rate=s.audio_sample_rate,
            session_timeout=300,
            serializer=serializer,
        ),
    )

    stt, llm, tts = build_voice_services(
        tts_speaker=resolved_speaker,
        tts_pace=resolved_pace,
        niche_id=resolved_niche_id,
        business_name=resolved_business,
        language=resolved_language,
        custom_system_prompt=custom_system_prompt,
        live_data=live_data,
    )

    logger.info(
        "Voice session config — niche={}, language={}, business='{}', sample_rate={} Hz, model={}, speaker={}, pace={}, vad_stop_secs=0.55",
        resolved_niche_id,
        resolved_language,
        resolved_business,
        s.audio_sample_rate,
        s.tts_model,
        resolved_speaker,
        resolved_pace,
    )

    # Silero VAD wired into the user aggregator (1.19.0 pattern) — enables
    # interruption handling (barge-in) after the opening greeting finishes.
    # MuteUntilFirstBotCompleteUserMuteStrategy keeps echo/room noise from
    # cancelling the initial greeting while still allowing barge-in later.
    user_params = LLMUserAggregatorParams(
        vad_analyzer=SileroVADAnalyzer(params=VADParams(stop_secs=0.55)),
        user_mute_strategies=[MuteUntilFirstBotCompleteUserMuteStrategy()],
    )
    # Live "lead captured" push to the browser UI (admin dashboard and the
    # public widget both receive a {"type": "lead"} event they can render).
    async def _on_lead_push(lead: dict[str, Any]) -> None:
        await transport.output().push_frame(
            OutputTransportMessageUrgentFrame({"type": "lead", "lead": lead})
        )

    save_lead_tool = make_save_lead_tool(
        resolved_niche_id,
        resolved_business,
        call_id=call_id,
        language=resolved_language,
        source=lead_source,
        client_id=client_id,
        on_lead=_on_lead_push,
    )
    context = LLMContext(tools=[save_lead_tool])
    user_aggregator, assistant_aggregator = LLMContextAggregatorPair(
        context, user_params=user_params
    )

    # Forward finalized user STT transcripts immediately to the browser UI
    # (LLMUserAggregator consumes TranscriptionFrame and doesn't forward it).
    @user_aggregator.event_handler("on_user_turn_stopped")
    async def _on_user_turn_stopped(aggregator, strategy, message):
        text = (getattr(message, "content", "") or "").strip()
        if text:
            logger.info("User transcript: {}", text)
            if call_id:
                try:
                    db.append_call_message(call_id, "user", text)
                except Exception:
                    logger.exception("Failed logging user transcript for call {}", call_id)
            await aggregator.push_frame(
                OutputTransportMessageUrgentFrame({"type": "transcript", "text": text})
            )

    bot_events = _BotEventForwarder(call_id=call_id)

    pipeline = Pipeline(
        [
            transport.input(),
            stt,
            user_aggregator,
            llm,
            bot_events,
            tts,
            transport.output(),
            assistant_aggregator,
        ]
    )
    worker = PipelineWorker(
        pipeline,
        cancel_on_idle_timeout=True,
        params=PipelineParams(
            audio_in_sample_rate=s.audio_sample_rate,
            audio_out_sample_rate=s.audio_sample_rate,
        ),
    )
    runner = WorkerRunner(handle_sigint=False)
    await runner.add_workers(worker)

    # ------------------------------------------------------------------
    # Strict server-side call cap (public widget sessions).
    # Starts the moment the pipeline runs. At ``warn_at`` seconds a polite
    # wrap-up is spoken + a JSON event is emitted; at ``cap_sec`` the pipeline
    # is cancelled so zero extra API billing happens.
    # ------------------------------------------------------------------
    async def _push_wrap_up() -> None:
        nudge = build_wrap_up_nudge(resolved_language)
        logger.info("Voice session {} wrap-up nudge at {}s", call_id, warn_at)
        await transport.input().push_frame(TTSSpeakFrame(text=nudge, interruptible=True))
        await transport.output().push_frame(
            OutputTransportMessageUrgentFrame({"type": "wrap_up", "message": "Wrapping up shortly"})
        )

    async def _push_session_ended() -> None:
        await transport.output().push_frame(
            OutputTransportMessageUrgentFrame({"type": "session_ended", "reason": "time_limit"})
        )

    cap_task = start_session_cap_timer(
        cap_sec,
        warn_at,
        on_wrap_up=_push_wrap_up,
        on_session_ended=_push_session_ended,
        on_cap_hit=lambda: runner.cancel(),
    )

    # Greet the caller immediately (non-interruptible), then let the agent drive the call.
    @transport.event_handler("on_client_connected")
    async def _on_connected(transport_, websocket_):
        greeting_text = build_greeting(
            niche_id=resolved_niche_id,
            language=resolved_language,
            business_name=resolved_business,
        )
        logger.info(
            "voice session connected — greeting ({}, {})",
            resolved_niche_id,
            resolved_language,
        )
        greeting = TTSSpeakFrame(text=greeting_text)
        greeting.interruptible = False
        await transport_.input().push_frame(greeting)

    @transport.event_handler("on_client_disconnected")
    async def _on_disconnected(transport_, websocket_):
        logger.info("voice client disconnected — cancelling session")
        _cancel_cap_task(cap_task)
        await runner.cancel()

    @transport.event_handler("on_session_timeout")
    async def _on_timeout(transport_, websocket_):
        logger.info("voice session idle timeout")
        _cancel_cap_task(cap_task)
        await runner.cancel()

    return runner


def _cancel_cap_task(cap_task: "asyncio.Task | None") -> None:
    """Best-effort cancellation of a running session-cap timer (no-op if finished)."""
    if cap_task is not None and not cap_task.done():
        cap_task.cancel()


async def stop_voice_session(runner: WorkerRunner) -> None:
    """Defensively end the session (disconnect/timeout already cancel it)."""
    try:
        await runner.cancel()
    except Exception:  # pragma: no cover - already-cancelled runner
        pass
