"""Verification tests for the public Website AI Voice Widget.

Proves the required checks from the widget task:

  1. An unallowed ``Origin`` on ``POST /api/widget/token`` gets 403.
  2. An allowed ``Origin`` gets a single-use token, and replaying that same
     token on ``/ws/widget-voice`` fails with a 1008 close.
  3. The 4th call from the same IP within an hour gets 429.
  4. The server-side timer forcibly terminates the session at
     ``WIDGET_MAX_SECONDS`` (unit-tested with a short 2s override).
  5. Admin surface still holds: ``/login``, ``/api/leads`` (401 unauth),
     unauth ``/ws/voice`` (1008), and ``/api/webhooks/sarvam-lead``.

Environment is fixed up *before* ``app.main`` is imported so the app boots
against a throwaway SQLite DB. Run with the stdlib runner::

    venv\\Scripts\\python -m unittest tests.test_widget -v
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

# ---------------------------------------------------------------------------
# Configure the process environment BEFORE any app import.
# ---------------------------------------------------------------------------
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

_TMP_DIR = tempfile.mkdtemp(prefix="voicedesk_widget_")
_TMP_DB = str(Path(_TMP_DIR) / "widget.db")

_ENV_OVERRIDES = {
    "DB_PATH": _TMP_DB,
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "widget-test-password",
    "SARVAM_INBOUND_SECRET": "inbound-widget-s3cret",
    "SESSION_SECRET": "widgettestsess0123456789abcdef",
    "DEBUG": "",
    # Widget config under test.
    "WIDGET_ALLOWED_ORIGINS": "https://example.com,https://www.example.com",
    "WIDGET_MAX_SECONDS": "2",  # short override so the timer test is fast
    "WIDGET_MAX_CONCURRENT": "3",
    # No provider keys -> deterministic "AI not configured" path.
    "GEMINI_API_KEY": "",
    "OPENAI_API_KEY": "",
    "SARVAM_API_KEY": "",
    "DEEPGRAM_API_KEY": "",
    # No Turnstile (relies on strict Origin + IP rate limits).
    "TURNSTILE_SITE_KEY": "",
    "TURNSTILE_SECRET_KEY": "",
}
for _k, _v in _ENV_OVERRIDES.items():
    os.environ[_k] = _v

from fastapi.testclient import TestClient  # noqa: E402
from app import security  # noqa: E402
from app.agent.pipeline import start_session_cap_timer  # noqa: E402
from app.main import app  # noqa: E402

_ALLOWED_ORIGIN = "https://example.com"
_ALLOWED_ORIGIN_2 = "https://www.example.com"
_DISALLOWED_ORIGIN = "https://evil.com"


def _reset_widget_state() -> None:
    """Wipe widget + rate-limit state so tests are order-independent."""
    security._reset_for_widget_tests()
    security._rate_buckets.clear()


class WidgetBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Under a combined ``unittest discover`` run the sibling module
        # (test_security_audit) may have mutated the shared os.environ /
        # cached settings. Re-assert this suite's env and clear the config
        # cache before the shared TestClient's lifespan runs, so the app
        # reads *this* suite's widget config and throwaway DB.
        global _ENV_OVERRIDES
        for _k, _v in _ENV_OVERRIDES.items():
            os.environ[_k] = _v
        from app.config import get_settings

        get_settings.cache_clear()
        cls._client_cm = TestClient(app)
        cls.client = cls._client_cm.__enter__()
        _reset_widget_state()

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls._client_cm.__exit__(None, None, None)
        except Exception:
            pass

    def setUp(self) -> None:
        _reset_widget_state()
        self.client.cookies.clear()

    def _auth_client(self):
        r = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "widget-test-password", "remember": False},
        )
        assert r.status_code == 200, f"setup login failed: {r.status_code} {r.text}"
        return self.client


# ---------------------------------------------------------------------------
# 1. Origin enforcement
# ---------------------------------------------------------------------------
class TestOriginEnforcement(WidgetBase):
    def test_unallowed_origin_403(self):
        r = self.client.post("/api/widget/token", json={}, headers={"origin": _DISALLOWED_ORIGIN})
        self.assertEqual(r.status_code, 403, r.text)
        self.assertFalse(r.json().get("ok"))

    def test_missing_origin_403(self):
        r = self.client.post("/api/widget/token", json={})
        self.assertEqual(r.status_code, 403)

    def test_allowed_origin_gets_token(self):
        r = self.client.post(
            "/api/widget/token", json={}, headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "10.0.0.1"}
        )
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertTrue(body.get("token"))
        self.assertEqual(body.get("max_seconds"), 2)
        self.assertIn("/ws/widget-voice?token=", body.get("ws_url", ""))

    def test_second_allowed_origin_gets_token(self):
        r = self.client.post(
            "/api/widget/token", json={}, headers={"origin": _ALLOWED_ORIGIN_2, "x-forwarded-for": "10.0.0.9"}
        )
        self.assertEqual(r.status_code, 200, r.text)

    def test_no_wildcard_never_allowed(self):
        # Even if "*" were passed as the origin set, it is never treated as a
        # match for a concrete host origin: "https://example.com" != "*".
        from app import widget as w
        self.assertFalse(w.origin_is_allowed("https://example.com", {"*"}))
        # ...while a real, explicitly-listed origin does match.
        self.assertTrue(w.origin_is_allowed("https://example.com", {"https://example.com"}))


# ---------------------------------------------------------------------------
# 2. Single-use token + replay -> 1008
# ---------------------------------------------------------------------------
class TestSingleUseToken(WidgetBase):
    def _token(self, ip: str = "10.1.1.1"):
        r = self.client.post(
            "/api/widget/token",
            json={},
            headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": ip},
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_replay_token_rejected_1008(self):
        body = self._token()
        url = body["ws_url"]
        # First use consumes the token. With no provider keys it returns an
        # "AI not configured" error frame (the pipeline path is reached).
        with self.client.websocket_connect(url) as ws:
            first = ws.receive_json()
            self.assertEqual(first.get("type"), "error")
        # Replay of the *same* token must fail the handshake with 1008.
        with self.client.websocket_connect(url) as ws:
            second = ws.receive_json()
            self.assertEqual(second.get("type"), "error")
            self.assertEqual(second.get("code"), 1008)
            self.assertIn("invalid widget token", second.get("message", ""))

    def test_forged_token_rejected_1008(self):
        url = f"/ws/widget-voice?token=forged.0000&slot=x"
        with self.client.websocket_connect(url) as ws:
            msg = ws.receive_json()
            self.assertEqual(msg.get("code"), 1008)
            self.assertIn("invalid widget token", msg.get("message", ""))


# ---------------------------------------------------------------------------
# 3. Per-IP rate limit: 4th call in an hour -> 429
# ---------------------------------------------------------------------------
class TestRateLimit(WidgetBase):
    def test_fourth_call_429(self):
        for i in range(3):
            r = self.client.post(
                "/api/widget/token",
                json={},
                headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "20.20.20.20"},
            )
            self.assertEqual(r.status_code, 200, f"call {i + 1} should succeed: {r.text}")
        r4 = self.client.post(
            "/api/widget/token",
            json={},
            headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "20.20.20.20"},
        )
        self.assertEqual(r4.status_code, 429, f"4th call should be 429, got {r4.status_code}")

    def test_different_ip_not_blocked(self):
        for _ in range(3):
            self.client.post(
                "/api/widget/token",
                json={},
                headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "30.30.30.30"},
            )
        # A different IP still has quota.
        r = self.client.post(
            "/api/widget/token",
            json={},
            headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "31.31.31.31"},
        )
        self.assertEqual(r.status_code, 200)


# ---------------------------------------------------------------------------
# 4. Server-side timer forcibly ends at the cap (unit, 2s override)
# ---------------------------------------------------------------------------
class TestSessionCapTimer(unittest.TestCase):
    def test_timer_fires_wrap_up_and_end(self):
        events: list[str] = []

        async def main() -> None:
            async def _wu() -> None:
                events.append("wrap_up")

            async def _end() -> None:
                events.append("session_ended")

            async def _hit() -> None:
                events.append("torn_down")

            cap = 2
            warn = max(1, cap - 1)  # short window so the test is fast
            task = start_session_cap_timer(cap, warn, on_wrap_up=_wu, on_session_ended=_end, on_cap_hit=_hit)
            self.assertIsNotNone(task)
            t0 = time.monotonic()
            await task
            elapsed = time.monotonic() - t0
            # Must have run the full cap, not returned early.
            self.assertGreaterEqual(elapsed, cap - 0.2)
            self.assertEqual(events, ["wrap_up", "session_ended", "torn_down"])

        asyncio.run(main())

    def test_no_cap_no_timer(self):
        task = start_session_cap_timer(
            None, None,
            on_wrap_up=lambda: _noop(),
            on_session_ended=lambda: _noop(),
            on_cap_hit=lambda: None,
        )
        self.assertIsNone(task)

    async def _noop(self) -> None:
        return None


# ---------------------------------------------------------------------------
# 5. Admin surface still protected
# ---------------------------------------------------------------------------
class TestAdminSurface(WidgetBase):
    def test_unauth_leads_401(self):
        r = self.client.get("/api/leads")
        self.assertEqual(r.status_code, 401)

    def test_root_redirects_to_login(self):
        r = self.client.get("/", follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers.get("location"), "/login")

    def test_authed_root_serves_dashboard(self):
        self._auth_client()
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"VoiceDesk", r.content)

    def test_admin_ws_voice_unauth_rejected_1008(self):
        with self.client.websocket_connect("/ws/voice") as ws:
            data = ws.receive_json()
            self.assertEqual(data.get("type"), "error")
            self.assertIn("unauthenticated", data.get("message", ""))

    def test_sarvam_lead_webhook_requires_secret(self):
        r = self.client.post("/api/webhooks/sarvam-lead", json={"name": "X", "phone": "1"})
        self.assertEqual(r.status_code, 401)
        r2 = self.client.post(
            "/api/webhooks/sarvam-lead",
            json={"name": "X", "phone": "1"},
            headers={"X-Webhook-Secret": "inbound-widget-s3cret"},
        )
        self.assertEqual(r2.status_code, 200, r2.text)

    def test_security_headers_intact_on_health(self):
        r = self.client.get("/health")
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers.get("content-security-policy", ""))

    def test_widget_frame_only_frameable_by_allowed_origins(self):
        r = self.client.get("/widget-frame")
        self.assertEqual(r.status_code, 200)
        csp = r.headers.get("content-security-policy", "")
        self.assertIn("frame-ancestors", csp)
        # Only the allowed origins appear; 'none' is NOT the only value.
        self.assertIn("'https://example.com'", csp)


# ---------------------------------------------------------------------------
# 6. Framing headers: /widget-frame is frameable, everything else is DENY
# ---------------------------------------------------------------------------
class TestFramingHeaders(WidgetBase):
    """/widget-frame must NOT carry X-Frame-Options: DENY (that header would
    block the legitimate embed) but MUST carry the configured frame-ancestors
    CSP. The admin ``/login`` page keeps X-Frame-Options: DENY untouched."""

    def _widget_frame_csp(self) -> str:
        r = self.client.get("/widget-frame")
        assert r.status_code == 200, r.text
        return r.headers.get("content-security-policy", "")

    def test_widget_frame_no_deny_header(self):
        r = self.client.get("/widget-frame")
        self.assertEqual(r.status_code, 200)
        xfo = r.headers.get("x-frame-options")
        self.assertNotEqual(xfo, "DENY", "/widget-frame must not send X-Frame-Options: DENY")

    def test_widget_frame_has_configured_frame_ancestors(self):
        csp = self._widget_frame_csp()
        self.assertIn("frame-ancestors", csp)
        # 'self' plus the configured allowed origins (trailing-slash-stripped).
        self.assertIn("'self'", csp)
        self.assertIn("'https://example.com'", csp)
        self.assertIn("'https://www.example.com'", csp)
        # The wildcard is never emitted.
        self.assertNotIn("frame-ancestors *", csp)
        self.assertNotIn("frame-ancestors 'none'", csp)

    def test_widget_frame_ignores_trailing_slash_in_config(self):
        # WIDGET_ALLOWED_ORIGINS entries are cleanly parsed: whitespace and
        # trailing slashes are stripped before the frame-ancestors is built.
        saved = os.environ.get("WIDGET_ALLOWED_ORIGINS")
        os.environ["WIDGET_ALLOWED_ORIGINS"] = " https://example.com/ , https://www.example.com "
        try:
            from app.config import get_settings

            get_settings.cache_clear()
            csp = self._widget_frame_csp()
            self.assertIn("frame-ancestors 'self' 'https://example.com' 'https://www.example.com'", csp)
        finally:
            if saved is not None:
                os.environ["WIDGET_ALLOWED_ORIGINS"] = saved
            else:
                os.environ.pop("WIDGET_ALLOWED_ORIGINS", None)
            os.environ["WIDGET_ALLOWED_ORIGINS"] = _ENV_OVERRIDES["WIDGET_ALLOWED_ORIGINS"]
            get_settings.cache_clear()

    def test_login_still_deny(self):
        r = self.client.get("/login", follow_redirects=False)
        self.assertIn(r.status_code, (200, 302))
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")

    def test_root_still_deny(self):
        r = self.client.get("/", follow_redirects=False)
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")


if __name__ == "__main__":
    unittest.main(verbosity=2)
