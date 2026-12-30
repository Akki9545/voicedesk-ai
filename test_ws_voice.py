"""Quick /ws/voice smoke test: connect, stream a few frames of silence,
confirm the greeting (bot_say JSON + TTS PCM audio) streams back, then end."""

import asyncio
import json
import sys

import httpx
import websockets


async def main() -> int:
    base = "http://127.0.0.1:8000"
    ws_url = "ws://127.0.0.1:8000/ws/voice"

    # 1. health check
    async with httpx.AsyncClient() as http:
        h = (await http.get(f"{base}/health")).json()
        print(
            "health:",
            {
                k: h.get(k)
                for k in (
                    "status",
                    "voice_ready",
                    "tts_model",
                    "tts_speaker",
                    "tts_pace",
                    "audio_sample_rate",
                    "stt_provider",
                )
            },
        )
        if not h.get("voice_ready"):
            print("ABORT: voice keys not ready")
            return 1

    sample_rate = int(h.get("audio_sample_rate") or 16000)

    # 2. open the websocket and stream ~2s of silence (mono s16le @ sample_rate)
    silence = b"\x00\x00" * (sample_rate * 2)  # 2s total across 4 sends
    received = {"bot_say": [], "errors": [], "pcm_bytes": 0, "frames": 0}

    async with websockets.connect(ws_url, max_size=None) as ws:
        print("WS connected to /ws/voice")

        async def sender():
            for _ in range(4):
                await ws.send(silence)
                await asyncio.sleep(0.5)

        async def receiver():
            try:
                while True:
                    msg = await asyncio.wait_for(ws.recv(), timeout=20)
                    if isinstance(msg, (bytes, bytearray)):
                        received["pcm_bytes"] += len(msg)
                        received["frames"] += 1
                    else:
                        try:
                            data = json.loads(msg)
                        except json.JSONDecodeError:
                            continue
                        t = data.get("type")
                        if t == "bot_say":
                            received["bot_say"].append(data.get("text"))
                        elif t == "error":
                            received["errors"].append(data.get("message") or str(data))
                        print(f"WS event: {json.dumps(data)}")
                        if t == "end":
                            break
            except asyncio.TimeoutError:
                print("receiver: 20s no more data — done collecting")
            except websockets.exceptions.ConnectionClosedOK:
                pass

        await asyncio.gather(sender(), receiver())
        await ws.send(json.dumps({"type": "end"}))  # clean session close

    dur_s = received["pcm_bytes"] / (2 * sample_rate) if sample_rate else 0.0
    print(
        f"\nresult: bot_say={received['bot_say']} errors={received['errors']} "
        f"pcm_bytes={received['pcm_bytes']} (frames={received['frames']}, "
        f"dur@{sample_rate}Hz={dur_s:.2f}s)"
    )
    ok = received["pcm_bytes"] > 0 and not received["errors"]
    print("PASS — greeting TTS audio streamed back over /ws/voice" if ok else "FAIL — missing audio or server error")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
