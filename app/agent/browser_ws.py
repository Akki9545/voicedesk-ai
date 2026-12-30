"""Raw-PCM + JSON event serializer for the browser mic test.

The Pipecat FastAPI websocket transport only moves audio if a serializer is
attached (``FrameSerializer``). The bundled telephony serializers (Plivo,
Twilio, ...) expect vendor wire protocols, so for the *local browser mic*
test we ship a small serializer with a dead-simple contract:

    wire -> pipeline : binary frames are raw 16-bit signed little-endian PCM
                       mono at the configured ``AUDIO_SAMPLE_RATE`` (default
                       16 kHz), wrapped into an ``InputAudioRawFrame``.
    pipeline -> wire : binary frames are raw PCM (the agent's TTS audio,
                       resampled to the out rate); JSON frames carry
                       human-readable events the UI can render:

        {"type": "transcript", "text": "..."}   # what the caller said (STT)
        {"type": "bot_say",    "text": "..."}   # what the agent said (TTS)
        {"type": "lead",       "lead": {...}}   # a captured lead (if wired)
        {"type": "end"}                           # session finished

When Prompt 2 moves to Plivo, set ``AUDIO_SAMPLE_RATE=8000`` and swap this
serializer for the bundled ``pipecat.serializers.plivo.PlivoFrameSerializer``.
"""

from __future__ import annotations

import json
from typing import Any

from loguru import logger

from pipecat.frames.frames import (
    CancelFrame,
    EndFrame,
    InputAudioRawFrame,
    OutputAudioRawFrame,
    OutputTransportMessageFrame,
    OutputTransportMessageUrgentFrame,
    TTSSpeakFrame,
    TranscriptionFrame,
)
from pipecat.processors.frame_processor import FrameProcessorSetup
from pipecat.serializers.base_serializer import FrameSerializer


class RawPCMWebSocketSerializer(FrameSerializer):
    """Binary PCM audio + JSON control/text events for a browser mic test.

    Both directions assume the same configured sample rate (mono, s16le), so
    no resampling is performed; the browser ``AudioContext`` must match.
    """

    def __init__(
        self,
        *,
        sample_rate: int = 16000,
        channels: int = 1,
    ) -> None:
        super().__init__(
            self.InputParams(
                audio_in_sample_rate=sample_rate,
                audio_out_sample_rate=sample_rate,
            )
        )
        self._sr = sample_rate
        self._channels = channels

    # -- pipeline -> wire -------------------------------------------------
    async def serialize(self, frame) -> list[str | bytes]:
        # Audio: forward the TTS PCM to the browser as a binary frame.
        if isinstance(frame, OutputAudioRawFrame):
            return [frame.audio]

        # Urgent/standard JSON events forwarded from the pipeline (e.g. live
        # user transcripts, bot spoken text, clear_audio on barge-in).
        if isinstance(frame, (OutputTransportMessageFrame, OutputTransportMessageUrgentFrame)):
            if frame.message is not None:
                return [json.dumps(frame.message)]
            return []

        # Fallback text/UI events if frames ever reach the output directly.
        if isinstance(frame, TranscriptionFrame):
            return [json.dumps({"type": "transcript", "text": frame.text})]
        if isinstance(frame, TTSSpeakFrame):
            return [json.dumps({"type": "bot_say", "text": frame.text})]
        if isinstance(frame, (EndFrame, CancelFrame)):
            return [json.dumps({"type": "end"})]
        # Ignore everything else (StartFrame, ControlFrames, LLM frames...).
        return []

    # -- wire -> pipeline -------------------------------------------------
    async def deserialize(self, data: str | bytes) -> list:
        # Binary mic audio (the only payload the browser test sends).
        if isinstance(data, (bytes, bytearray)):
            return [
                InputAudioRawFrame(
                    audio=bytes(data),
                    sample_rate=self._sr,
                    num_channels=self._channels,
                )
            ]
        # Text JSON (e.g. {"type":"end"}). Currently only "end" is honoured.
        if isinstance(data, str):
            try:
                msg = json.loads(data)
            except json.JSONDecodeError:
                return []
            if isinstance(msg, dict) and msg.get("type") == "end":
                return [EndFrame()]
        return []

    # -- setup ----------------------------------------------------------
    async def setup(self, setup: FrameProcessorSetup) -> None:
        await super().setup(setup)

    def __repr__(self) -> str:  # pragma: no cover
        return f"RawPCMWebSocketSerializer(sample_rate={self._sr})"


__all__ = ["RawPCMWebSocketSerializer"]
