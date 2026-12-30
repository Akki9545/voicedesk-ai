"""Quick /ws/voice smoke test: login, open the (now-authenticated) websocket,
stream a few frames of silence, confirm the greeting (bot_say JSON + TTS PCM
audio) streams back, then end.

The dashboard is deny-by-default: /ws/voice requires a logged-in session cookie,
so this smoke test first authenticates against POST /api/auth/login using the
same ADMIN_USERNAME / ADMIN_PASSWORD the server reads from its environment,
carries the resulting HttpOnly cookie into the websocket handshake, and then
streams.

Run the server first (e.g. `uvicorn app.main:app --port 8000` with .env loaded),
then:  venv\\Scripts\\python test_ws_voice.py
"""

import asyncio
import json
import os
import sys

import httpx
import websockets

try:
    from dotenv import load_dotenv  # mirror the app's env loading for credentials
    load_dotenv()
except Exception:
    pass


async def main() -> int:
    base = "http://127.0.0.1:8000"
    ws_url = "ws://127.0.0.1:8000/ws/voice"

    username = os.environ.get("ADMIN_USERNAME", "admin").strip()
    password = os.environ.get("ADMIN_PASSWORD", "").strip()

    # 1. health check (public, minimal)
    async with httpx.AsyncClient() as http:
        h = (await http.get(f"{base}/health")).json()
        print("health:", {k: h.get(k) for k in ("status",)})

    # 2. authenticate -> grab the session cookie for the WS handshake
    cookie_jar: dict[str, str] = {}
    if not password:
        print("ABORT: ADMIN_PASSWORD not set — login is fail-closed (set it in .env)")
        return 1

    async with httpx.AsyncClient() as http:
        login = await http.post(
            f"{base}/api/auth/login",
            json={"username": username, "password": password, "remember": False},
        )
        if login.status_code != 200:
            print(f"ABORT: login failed ({login.status_code}): {login.text[:200]}")
            return 1
        # httpx stores the Set-Cookie on the response; carry it manually.
        set_cookie = login.headers.get("set-cookie", "")
        if set_cookie:
            pair = set_cookie.split(";", 1)[0]
            if "=" in pair:
                name, value = pair.split("=", 1)
                cookie_jar[name.strip()] = value.strip()
        session_cookie = cookie_jar.get("voicedesk_session", "")
        if not session_cookie:
            print("ABORT: no session cookie returned by login")
            return 1
        print(f"authenticated as {username} (cookie {session_cookie[:6]}…)")

    # 3. sample rate: the public /health is minimal, so fall back to 16k
    #    (or read it from the auth-protected status endpoint via a quick call).
    sample_rate = 16000
    async with httpx.AsyncClient(cookies=cookie_jar) as http:
        try:
            st = await http.get(f"{base}/api/system/status")
            if st.status_code == 200:
                sample_rate = int(st.json().get("audio_sample_rate") or 16000)
        except Exception:
            pass

    # 4. open the websocket with the session cookie and stream ~2s of silence.
    silence = b"\x00\x00" * (sample_rate * 2)  # 2s total across 4 sends
    received = {"bot_say": [], "errors": [], "pcm_bytes": 0, "frames": 0}
    cookie_header = " ".join(f"{k}={v}" for k, v in cookie_jar.items())

    async with websockets.connect(
        ws_url,
        max_size=None,
        additional_headers={"Cookie": cookie_header},
    ) as ws:
        print("WS connected to /ws/voice (authenticated)")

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
        try:
            await ws.send(json.dumps({"type": "end"}))  # clean session close
        except Exception:
            pass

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
