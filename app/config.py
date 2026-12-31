"""Central, safe configuration loading for the Hinglish Voice Agent.

All secrets are read from the environment (populated by ``.env`` via
``python-dotenv``) and validated with Pydantic. No raw key ever leaves this
module — the app only ever exposes *booleans* for whether a key is set.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

# Load .env from the project root regardless of the current working directory.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(_PROJECT_ROOT / ".env")

# Verified bulbul:v4-flash Hinglish/Hindi speakers (female receptionists first,
# then male options). Used to validate /ws/voice?speaker=... overrides.
BULBUL_V4_FLASH_SPEAKERS: tuple[str, ...] = (
    "simran_enhi_customer",
    "ishita_enhi_customer",
    "shalini_enhi_customer",
    "ritu_hi_customer_warm",
    "shubh_enhi_companion",
    "sunny_enhi_customer",
)


class Settings(BaseModel):
    """Validated runtime settings.

    Every provider key is optional so the server always boots; each field is
    only "active" when a value is present. ``/health`` reports presence,
    never the value.
    """

    # -- Business -----------------------------------------------------------
    business_name: str = Field(default="VoiceDesk AI")
    # CRM / lead destination (Next.js clinic site, Firebase, CRM, or WhatsApp)
    crm_webhook_url: str | None = Field(default=None)
    crm_webhook_secret: str | None = Field(default=None)
    # Optional inbound secret for the Sarvam Cloud Voice Agent phone-lead webhook.
    # When set, POST /api/webhooks/sarvam-lead requires a matching
    # X-Webhook-Secret header or Authorization: Bearer <secret>. When unset,
    # the endpoint stays open for local testing.
    sarvam_inbound_secret: str | None = Field(default=None)

    # -- Provider API keys (all optional at boot) --------------------------
    sarvam_api_key: str | None = Field(default=None)
    gemini_api_key: str | None = Field(default=None)
    openai_api_key: str | None = Field(default=None)
    deepgram_api_key: str | None = Field(default=None)

    # -- Model / voice selection --------------------------------------------
    # LLM provider: "gemini" | "openai"
    llm_provider: str = Field(default="gemini")
    gemini_model: str = Field(default="gemini-3.5-flash-lite")
    openai_model: str = Field(default="gpt-4o-mini")

    # STT provider: "sarvam" (primary, natural Hinglish) | "deepgram" (fallback)
    stt_provider: str = Field(default="sarvam")
    # Sarvam STT model + language. Realtime endpoint (pipecat 1.19.0) only
    # accepts saaras:v3-realtime (beta) or saaras:v4.
    sarvam_stt_model: str = Field(default="saaras:v3-realtime")
    sarvam_language: str = Field(default="hi")

    # TTS: Sarvam Bulbul (natural Indian Hinglish). "v4-flash" is the recommended
    # low-latency model; "v4" is higher quality but slower.
    tts_model: str = Field(default="bulbul:v4-flash")
    # Valid bulbul:v4-flash female Hinglish/Hindi receptionist voice (verified against
    # Sarvam's live API catalogue). Override via SARVAM_TTS_SPEAKER in .env.
    sarvam_tts_speaker: str = Field(default="ritu_hi_customer_warm")
    # Speech pace multiplier for bulbul:v3 / bulbul:v4-flash (allowed: 0.5–2.0).
    sarvam_tts_pace: float = Field(default=0.98)
    # Kept as an alias for backwards compatibility with older configs/callers.
    tts_voice: str | None = Field(default=None)

    # Deepgram fallback STT model
    deepgram_model: str = Field(default="nova-3")
    deepgram_language: str = Field(default="hi")

    # -- Public website voice widget ----------------------------------------
    # Comma-separated allowed *embedding* site origins for the public widget
    # (never "*"). Empty => the public widget is disabled (fail-closed).
    widget_allowed_origins: str = Field(default="")
    # Public canonical origin (scheme://host, no path) of this deployment,
    # e.g. https://voicedesk-ai-production.up.railway.app. Used by the
    # GET /widget.js server to inject the embed's public root so the 1-line
    # script points its iframe/API calls at the deployed origin instead of
    # whatever host the browser sees. Leave empty to fall back to deriving
    # the origin from each request's Host + X-Forwarded-Proto headers.
    public_base_url: str = Field(default="")
    # Hard server-side call cap for public widget sessions (seconds). The UI
    # gets a gentle wrap-up a few seconds earlier and the pipeline is torn down
    # at this limit so no extra API billing occurs.
    widget_max_seconds: int = Field(default=90)
    # Maximum concurrently active public widget voice sessions, globally.
    widget_max_concurrent: int = Field(default=3)
    # Optional Cloudflare Turnstile keys. When widget_turnstile_secret_key is
    # set, tokens must be verified server-side before a call token is issued;
    # otherwise the widget relies on strict Origin + per-IP rate limits.
    turnstile_site_key: str | None = Field(default=None)
    turnstile_secret_key: str | None = Field(default=None)

    # Audio sample rate shared by browser mic, STT, TTS, pipeline, transport,
    # and browser playback (Sarvam Realtime STT accepts 8000 or 16000 Hz).
    audio_sample_rate: int = Field(default=16000)

    # -----------------------------------------------------------------------
    @field_validator("llm_provider")
    @classmethod
    def _validate_provider(cls, v: str) -> str:
        v = v.lower()
        if v not in {"gemini", "openai"}:
            raise ValueError("llm_provider must be 'gemini' or 'openai'")
        return v

    @field_validator("stt_provider")
    @classmethod
    def _validate_stt(cls, v: str) -> str:
        v = v.lower()
        if v not in {"sarvam", "deepgram"}:
            raise ValueError("stt_provider must be 'sarvam' or 'deepgram'")
        return v

    @field_validator("sarvam_tts_pace")
    @classmethod
    def _validate_tts_pace(cls, v: float) -> float:
        if not (0.5 <= v <= 2.0):
            raise ValueError("sarvam_tts_pace must be between 0.5 and 2.0")
        return v

    @field_validator("widget_max_seconds")
    @classmethod
    def _validate_widget_max_seconds(cls, v: int) -> int:
        # Hard billing cap: public widget calls can never exceed 90 seconds,
        # even when WIDGET_MAX_SECONDS is configured higher.
        return min(v, 90)

    # -- Presence checks (booleans only) ------------------------------------
    @property
    def sarvam_configured(self) -> bool:
        return bool(self.sarvam_api_key)

    @property
    def gemini_configured(self) -> bool:
        return bool(self.gemini_api_key)

    @property
    def openai_configured(self) -> bool:
        return bool(self.openai_api_key)

    @property
    def deepgram_configured(self) -> bool:
        return bool(self.deepgram_api_key)

    @property
    def llm_key_available(self) -> bool:
        return self.gemini_configured if self.llm_provider == "gemini" else self.openai_configured

    @property
    def stt_key_available(self) -> bool:
        return (
            self.sarvam_configured
            if self.stt_provider == "sarvam"
            else self.deepgram_configured
        )

    @property
    def widget_turnstile_enabled(self) -> bool:
        return bool(self.turnstile_secret_key)

    def widget_allowed_origin_set(self) -> set[str]:
        """Normalized (no trailing slash) set of allowed widget origins.

        An empty/whitespace entry never yields ``*`` — the widget is
        fail-closed unless a concrete origin is listed.
        """
        raw = self.widget_allowed_origins
        if not raw:
            return set()
        out: set[str] = set()
        for part in raw.split(","):
            o = part.strip().rstrip("/")
            if o:
                out.add(o)
        return out


def _env(key: str, default: str | None = None) -> str | None:
    """Read an env var, returning None for empty strings."""
    val = os.environ.get(key)
    if val is None or val == "":
        return default
    return val


@lru_cache
def get_settings() -> Settings:
    """Return the cached, environment-derived settings object."""
    speaker = (
        _env("SARVAM_TTS_SPEAKER")
        or _env("TTS_VOICE")
        or "ritu_hi_customer_warm"
    )
    return Settings(
        business_name=_env("BUSINESS_NAME", "VoiceDesk AI") or "VoiceDesk AI",
        crm_webhook_url=_env("CRM_WEBHOOK_URL"),
        crm_webhook_secret=_env("CRM_WEBHOOK_SECRET"),
        sarvam_inbound_secret=_env("SARVAM_INBOUND_SECRET"),
        sarvam_api_key=_env("SARVAM_API_KEY"),
        gemini_api_key=_env("GEMINI_API_KEY"),
        openai_api_key=_env("OPENAI_API_KEY"),
        deepgram_api_key=_env("DEEPGRAM_API_KEY"),
        llm_provider=_env("LLM_PROVIDER", "gemini") or "gemini",
        gemini_model=_env("GEMINI_MODEL", "gemini-3.5-flash-lite") or "gemini-3.5-flash-lite",
        openai_model=_env("OPENAI_MODEL", "gpt-4o-mini") or "gpt-4o-mini",
        stt_provider=_env("STT_PROVIDER", "sarvam") or "sarvam",
        sarvam_stt_model=_env("SARVAM_STT_MODEL", "saaras:v3-realtime") or "saaras:v3-realtime",
        sarvam_language=_env("SARVAM_LANGUAGE", "hi") or "hi",
        tts_model=_env("TTS_MODEL", "bulbul:v4-flash") or "bulbul:v4-flash",
        sarvam_tts_speaker=speaker,
        sarvam_tts_pace=float(_env("SARVAM_TTS_PACE", "0.98") or 0.98),
        tts_voice=speaker,
        deepgram_model=_env("DEEPGRAM_MODEL", "nova-3") or "nova-3",
        deepgram_language=_env("DEEPGRAM_LANGUAGE", "hi") or "hi",
        audio_sample_rate=int(_env("AUDIO_SAMPLE_RATE", "16000") or 16000),
        public_base_url=(_env("PUBLIC_BASE_URL") or "").strip().rstrip("/"),
        widget_allowed_origins=_env("WIDGET_ALLOWED_ORIGINS") or "",
        widget_max_seconds=int(_env("WIDGET_MAX_SECONDS", "90") or 90),
        widget_max_concurrent=int(_env("WIDGET_MAX_CONCURRENT", "3") or 3),
        turnstile_site_key=_env("TURNSTILE_SITE_KEY"),
        turnstile_secret_key=_env("TURNSTILE_SECRET_KEY"),
    )
