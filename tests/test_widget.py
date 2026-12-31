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
  6. ``GET /widget.js`` injects the deployment's public origin (from
     ``PUBLIC_BASE_URL`` or the request's ``X-Forwarded-Proto`` /
     ``X-Forwarded-Host`` / ``Host`` headers) and never outputs a loopback
     origin or the invalid ``allow-microphone`` sandbox token;
     ``GET /widget-frame`` returns a valid ``frame-ancestors`` CSP without
     ``X-Frame-Options: DENY``.

Environment is fixed up *before* ``app.main`` is imported so the app boots
against a throwaway SQLite DB. Run with the stdlib runner::

    venv\\Scripts\\python -m unittest tests.test_widget -v
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode, urlparse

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
        r = self.client.get("/widget-frame", follow_redirects=False)
        self.assertEqual(r.status_code, 200)
        csp = r.headers.get("content-security-policy", "")
        self.assertIn("frame-ancestors", csp)
        # Only the allowed origins appear as bare (unquoted) CSP source origins.
        self.assertIn("https://example.com", csp)
        self.assertNotIn("'https://example.com'", csp)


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
        r = self.client.get("/widget-frame", follow_redirects=False)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("x-frame-options", {k.lower() for k in r.headers.keys()})

    def test_widget_frame_has_configured_frame_ancestors(self):
        csp = self._widget_frame_csp()
        self.assertIn("frame-ancestors", csp)
        # 'self' plus bare (unquoted) configured allowed origins (trailing-slash-stripped).
        self.assertIn("'self'", csp)
        self.assertIn("https://example.com", csp)
        self.assertIn("https://www.example.com", csp)
        self.assertNotIn("'https://example.com'", csp)
        self.assertNotIn("'https://www.example.com'", csp)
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
            self.assertIn("frame-ancestors 'self' https://example.com https://www.example.com", csp)
        finally:
            if saved is not None:
                os.environ["WIDGET_ALLOWED_ORIGINS"] = saved
            else:
                os.environ.pop("WIDGET_ALLOWED_ORIGINS", None)
            os.environ["WIDGET_ALLOWED_ORIGINS"] = _ENV_OVERRIDES["WIDGET_ALLOWED_ORIGINS"]
            get_settings.cache_clear()

    def test_widget_frame_allowed_origins_env_regression(self):
        # Regression: unauthenticated GET /widget-frame through the full app
        # must return 200 (no redirect), omit X-Frame-Options, and emit valid
        # unquoted frame-ancestors straight from os.getenv("WIDGET_ALLOWED_ORIGINS")
        # even when trailing commas/spaces exist and without clearing caches.
        saved = os.environ.get("WIDGET_ALLOWED_ORIGINS")
        os.environ["WIDGET_ALLOWED_ORIGINS"] = (
            "https://clinic.softwarepro.online, https://softwarepro.online,"
        )
        try:
            r = self.client.get("/widget-frame", follow_redirects=False)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertNotIn("x-frame-options", {k.lower() for k in r.headers.keys()})
            csp = r.headers.get("content-security-policy", "")
            self.assertIn(
                "frame-ancestors 'self' https://clinic.softwarepro.online https://softwarepro.online",
                csp,
            )
            self.assertNotIn("'https://clinic.softwarepro.online'", csp)
            self.assertNotIn("'https://softwarepro.online'", csp)
            self.assertIn("https://challenges.cloudflare.com", csp)
            self.assertIn("wss:", csp)
            self.assertIn("https:", csp)
        finally:
            if saved is not None:
                os.environ["WIDGET_ALLOWED_ORIGINS"] = saved
            else:
                os.environ.pop("WIDGET_ALLOWED_ORIGINS", None)

    def test_login_still_deny(self):
        r = self.client.get("/login", follow_redirects=False)
        self.assertIn(r.status_code, (200, 302))
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")

    def test_root_still_deny(self):
        r = self.client.get("/", follow_redirects=False)
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")


# ---------------------------------------------------------------------------
# 7. GET /widget.js embed-script origin injection + framing headers
# ---------------------------------------------------------------------------
class TestWidgetScriptOrigin(WidgetBase):
    """``GET /widget.js`` must never point customer browsers at a dead
    loopback origin (the live ``127.0.0.1:8000 ERR_CONNECTION_REFUSED`` bug),
    must never ship the invalid ``allow-microphone`` sandbox token, and must
    still frame ``/widget-frame`` with a valid ``frame-ancestors`` CSP while
    keeping ``X-Frame-Options: DENY`` off that document.

    The server injects the deployment origin by replacing the
    ``__WIDGET_SERVER_ORIGIN__`` placeholder in the static template,
    resolved from ``PUBLIC_BASE_URL`` or the request's
    ``X-Forwarded-Proto`` / ``X-Forwarded-Host`` / ``Host`` headers.
    """

    _PROD_HOST = "voicedesk-ai-production.up.railway.app"
    _HEADERS = {
        "host": _PROD_HOST,
        "x-forwarded-proto": "https",
    }

    def _body(self, headers=None):
        r = self.client.get("/widget.js", headers=headers or self._HEADERS)
        self.assertEqual(r.status_code, 200, r.text)
        return r

    def _assert_valid_js(self, content: bytes) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        with tempfile.NamedTemporaryFile(suffix=".js", delete=False) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        try:
            proc = subprocess.run(
                [node, "--check", tmp_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"node --check failed:\n{proc.stderr}")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def test_prod_host_injects_public_origin(self):
        body = self._body().text
        # The public origin *is* present as a single valid JS string literal.
        self.assertIn(f'const WIDGET_SERVER_ORIGIN = "https://{self._PROD_HOST}";', body)
        self.assertNotIn('""https://', body)
        # The un-substituted placeholder is gone from the served copy.
        self.assertNotIn("__WIDGET_SERVER_ORIGIN__", body)

    def test_prod_host_widget_js_passes_node_syntax_check(self):
        r = self.client.get(
            "/widget.js",
            headers={
                "Host": self._PROD_HOST,
                "X-Forwarded-Proto": "https",
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn(f'const WIDGET_SERVER_ORIGIN = "https://{self._PROD_HOST}";', r.text)
        self.assertNotIn('""https://', r.text)
        self.assertNotIn("__WIDGET_SERVER_ORIGIN__", r.text)
        self._assert_valid_js(r.content)

    def test_prod_host_never_outputs_loopback_or_invalid_sandbox(self):
        body = self._body().text
        # The live bug: the served embed script must never point the browser at
        # a loopback/localhost origin (no 127.0.0.1:8000, no http://localhost).
        for bad in ("127.0.0.1", "http://127.0.0.1", "http://localhost", "127.0.0.1:8000"):
            self.assertNotIn(bad, body)
        # The invalid `allow-microphone` sandbox token is gone; the frame keeps
        # the delegated mic/autoplay permission flags instead.
        self.assertNotIn("allow-microphone", body)
        self.assertIn("microphone; autoplay", body)
        # No `sandbox` attribute is set on the iframe (the one Chromium warned
        # about) — the token `sandbox` does not appear anywhere in the source.
        self.assertNotIn("sandbox", body)

    def test_widget_js_orb_and_close_postmessage(self):
        body = self._body().text
        self.assertIn("voicedesk:end-call", body)
        self.assertIn("postMessage({ type: 'voicedesk:end-call' }, widgetOrigin)", body)
        self.assertIn("function toggle()", body)
        self.assertIn("orb-ring", body)
        self.assertIn("orb-eq", body)
        self._assert_valid_js(body.encode("utf-8"))

    def test_loopback_host_is_never_injected(self):
        # Even a raw loopback Host must not leak into the served script:
        # the helper yields "" so the client derives the origin from the
        # <script> URL instead.
        r = self.client.get("/widget.js", headers={"host": "127.0.0.1:8000", "x-forwarded-proto": "https"})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("127.0.0.1:8000", r.text)
        self.assertNotIn("127.0.0.1", r.text)
        # The placeholder becomes an empty JS string literal (no usable origin)
        # so the client's fallback path (script-tag URL) kicks in validly.
        self.assertIn('const WIDGET_SERVER_ORIGIN = "";', r.text)
        self.assertNotIn('""""', r.text)
        self._assert_valid_js(r.content)

    def test_public_base_url_wins_over_headers(self):
        # PUBLIC_BASE_URL, when set, is the canonical origin regardless of
        # the request Host (covers a proxied deployment where Host is the
        # container's loopback address).
        saved = os.environ.get("PUBLIC_BASE_URL")
        os.environ["PUBLIC_BASE_URL"] = "https://public.voicedesk-ai.example.com/"
        try:
            from app.config import get_settings

            get_settings.cache_clear()
            body = self._body().text  # request Host is the prod Railway host
            self.assertIn('"https://public.voicedesk-ai.example.com"', body)
            self.assertNotIn(self._PROD_HOST, body)
        finally:
            if saved is not None:
                os.environ["PUBLIC_BASE_URL"] = saved
            else:
                os.environ.pop("PUBLIC_BASE_URL", None)
            from app.config import get_settings

            get_settings.cache_clear()

    def test_widget_frame_framing_headers_on_prod_host(self):
        r = self.client.get("/widget-frame", headers=self._HEADERS, follow_redirects=False)
        self.assertEqual(r.status_code, 200, r.text)
        # /widget-frame must NOT send X-Frame-Options (that would block the
        # legitimate cross-site embed).
        self.assertNotIn("x-frame-options", {k.lower() for k in r.headers.keys()})
        csp = r.headers.get("content-security-policy", "")
        # Valid unquoted frame-ancestors: 'self' + the allowed
        # (trailing-slash-stripped) widget origins — never '*', never 'none'.
        self.assertIn("frame-ancestors 'self' https://example.com https://www.example.com", csp)
        self.assertNotIn("'https://example.com'", csp)
        self.assertNotIn("'https://www.example.com'", csp)
        self.assertNotIn("frame-ancestors 'none'", csp)
        self.assertNotIn("frame-ancestors *", csp)
        # connect-src allows the widget's own websocket + config fetch.
        self.assertIn("wss:", csp)
        self.assertIn("https:", csp)

    def test_admin_pages_keep_deny(self):
        # DENY stays on the non-widget admin surfaces.
        for path in ("/login", "/health"):
            r = self.client.get(path, headers=self._HEADERS, follow_redirects=False)
            self.assertEqual(r.headers.get("x-frame-options"), "DENY")

    def test_widget_frame_turnstile_csp_when_enabled(self):
        # When Turnstile is configured the frame CSP additionally permits the
        # Cloudflare challenge domain (script/frame/img/connect sources).
        saved = os.environ.get("TURNSTILE_SECRET_KEY")
        os.environ["TURNSTILE_SECRET_KEY"] = "0xTEST.turnstile.secret"
        try:
            from app.config import get_settings

            get_settings.cache_clear()
            r = self.client.get("/widget-frame", headers=self._HEADERS)
            csp = r.headers.get("content-security-policy", "")
            self.assertIn("https://challenges.cloudflare.com", csp)
        finally:
            if saved is not None:
                os.environ["TURNSTILE_SECRET_KEY"] = saved
            else:
                os.environ.pop("TURNSTILE_SECRET_KEY", None)
            from app.config import get_settings

            get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 8. End-to-end /widget-frame -> /api/widget/token -> /ws/widget-voice flow
# ---------------------------------------------------------------------------
class TestWidgetFrameEndToEnd(WidgetBase):
    """Simulate the live Railway iframe embedded on clinic.softwarepro.online."""

    _RAILWAY_HOST = "voicedesk-ai-production-15fd93fd.up.railway.app"
    _RAILWAY_ORIGIN = f"https://{_RAILWAY_HOST}"
    _CLINIC_ORIGIN = "https://clinic.softwarepro.online"

    def _with_env(self, overrides: dict[str, str]):
        saved = {k: os.environ.get(k) for k in overrides}
        for k, v in overrides.items():
            os.environ[k] = v
        from app.config import get_settings

        get_settings.cache_clear()
        return saved

    def _restore_env(self, saved: dict[str, str | None]) -> None:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        from app.config import get_settings

        get_settings.cache_clear()

    def _prod_headers(self, *, origin: str | None = None, ip: str = "203.0.113.10") -> dict[str, str]:
        headers = {
            "Host": self._RAILWAY_HOST,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": ip,
        }
        if origin is not None:
            headers["Origin"] = origin
        return headers

    def _assert_inline_js_valid(self, html: str) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        match = re.search(r"<script>([\s\S]*?)</script>", html)
        self.assertIsNotNone(match, "expected inline <script> in /widget-frame")
        with tempfile.NamedTemporaryFile(suffix=".js", mode="w", encoding="utf-8", delete=False) as tmp:
            tmp.write(match.group(1))
            tmp_path = tmp.name
        try:
            proc = subprocess.run(
                [node, "--check", tmp_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"inline JS syntax error:\n{proc.stderr}")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def test_e2e_dental_clinic_60s_turnstile_same_origin_iframe(self):
        saved = self._with_env(
            {
                "WIDGET_ALLOWED_ORIGINS": self._CLINIC_ORIGIN,
                "WIDGET_MAX_SECONDS": "60",
                "TURNSTILE_SITE_KEY": "0x4AAAAAAA_site_key",
                "TURNSTILE_SECRET_KEY": "0x4AAAAAAA_secret_key",
            }
        )
        try:
            # 1) Load /widget-frame as the iframe embedded on clinic.softwarepro.online.
            frame_resp = self.client.get(
                "/widget-frame",
                params={
                    "niche": "dental_clinic",
                    "language": "hi-IN",
                    "parent_origin": self._CLINIC_ORIGIN,
                },
                headers={
                    "Host": self._RAILWAY_HOST,
                    "X-Forwarded-Proto": "https",
                },
            )
            self.assertEqual(frame_resp.status_code, 200, frame_resp.text)
            self.assertNotIn("x-frame-options", {k.lower() for k in frame_resp.headers})
            self.assertIn(
                f"frame-ancestors 'self' {self._CLINIC_ORIGIN}",
                frame_resp.headers.get("content-security-policy", ""),
            )
            self.assertIn("60-second", frame_resp.text)
            self.assertIn("01:00", frame_resp.text)
            self.assertNotIn("90-second", frame_resp.text)
            self.assertNotIn("__WIDGET_MAX_SECONDS__", frame_resp.text)
            self.assertNotIn("__WIDGET_MAX_TIMER__", frame_resp.text)
            # Cleanup, End Call button, Turnstile invisible pill, and live 5-bar orb waveform.
            self.assertIn("voicedesk:end-call", frame_resp.text)
            self.assertIn("pagehide", frame_resp.text)
            self.assertIn("beforeunload", frame_resp.text)
            self.assertIn("Securing AI line...", frame_resp.text)
            self.assertIn("appearance: 'interaction-only'", frame_resp.text)
            self.assertIn("createAnalyser()", frame_resp.text)
            self.assertEqual(frame_resp.text.count('class="wbar"'), 5)
            self.assertIn("el.start.hidden = true;", frame_resp.text)
            self.assertIn("el.end.hidden = false;", frame_resp.text)
            self._assert_inline_js_valid(frame_resp.text)

            # 2) POST /api/widget/token with exact widget-frame payload shape and
            #    a realistic Cloudflare Turnstile token (>512 chars — previously 422!).
            long_turnstile = "0." + ("AbCdEf0123456789_-" * 70)  # 1,262 chars
            payload = {
                "turnstile_token": long_turnstile,
                "language": "hi-IN",
                "niche": "dental_clinic",
                "parent_origin": self._CLINIC_ORIGIN,
            }
            with mock.patch("app.security.verify_turnstile", return_value=(True, "")) as vt:
                tok_resp = self.client.post(
                    "/api/widget/token",
                    json=payload,
                    headers={
                        **self._prod_headers(origin=self._RAILWAY_ORIGIN),
                        "Content-Type": "application/json",
                    },
                )
            vt.assert_called_once()
            self.assertEqual(tok_resp.status_code, 200, tok_resp.text)
            body = tok_resp.json()
            self.assertTrue(body.get("token"))
            self.assertEqual(body.get("max_seconds"), 60)
            self.assertEqual(body.get("wrap_up_seconds"), 48)
            ws_url = body.get("ws_url", "")
            self.assertTrue(
                ws_url.startswith(f"wss://{self._RAILWAY_HOST}/ws/widget-voice?token="),
                f"unexpected ws_url: {ws_url}",
            )

            # 3) Connect to /ws/widget-voice with the Railway https:// Origin header
            #    (RFC 6455 browser behavior) and query params built by widget-frame.
            parsed = urlparse(ws_url)
            extra = urlencode(
                {
                    "language": "hi-IN",
                    "niche": "dental_clinic",
                    "parent_origin": self._CLINIC_ORIGIN,
                }
            )
            ws_path = f"{parsed.path}?{parsed.query}&{extra}"
            with self.client.websocket_connect(
                ws_path,
                headers=self._prod_headers(origin=self._RAILWAY_ORIGIN),
            ) as ws:
                msg = ws.receive_json()
                self.assertEqual(msg.get("type"), "error")
                self.assertNotEqual(msg.get("code"), 1008, f"unexpected policy rejection: {msg}")
                self.assertIn("AI is not configured", msg.get("message", ""))
        finally:
            self._restore_env(saved)

    def test_same_origin_railway_without_parent_origin_allowed(self):
        saved = self._with_env(
            {
                "WIDGET_ALLOWED_ORIGINS": self._CLINIC_ORIGIN,
                "WIDGET_MAX_SECONDS": "60",
            }
        )
        try:
            r = self.client.post(
                "/api/widget/token",
                json={"turnstile_token": None, "language": "en-IN", "niche": "dental_clinic"},
                headers=self._prod_headers(origin=self._RAILWAY_ORIGIN, ip="203.0.113.11"),
            )
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertEqual(body["max_seconds"], 60)
            self.assertTrue(body["ws_url"].startswith(f"wss://{self._RAILWAY_HOST}/ws/widget-voice?token="))
        finally:
            self._restore_env(saved)

    def test_unauthorized_origin_and_parent_origin_rejected_403(self):
        saved = self._with_env(
            {
                "WIDGET_ALLOWED_ORIGINS": self._CLINIC_ORIGIN,
                "WIDGET_MAX_SECONDS": "60",
            }
        )
        try:
            # Spoofed parent_origin from an unauthorized Origin -> 403.
            r1 = self.client.post(
                "/api/widget/token",
                json={"language": "hi-IN", "niche": "dental_clinic", "parent_origin": self._CLINIC_ORIGIN},
                headers=self._prod_headers(origin="https://evil.example", ip="203.0.113.12"),
            )
            self.assertEqual(r1.status_code, 403, r1.text)
            self.assertIn("origin not allowed", r1.json().get("detail", ""))

            # Same-origin Railway iframe claiming an unauthorized parent_origin -> 403.
            r2 = self.client.post(
                "/api/widget/token",
                json={"language": "hi-IN", "niche": "dental_clinic", "parent_origin": "https://evil.example"},
                headers=self._prod_headers(origin=self._RAILWAY_ORIGIN, ip="203.0.113.13"),
            )
            self.assertEqual(r2.status_code, 403, r2.text)
            self.assertIn("parent origin not allowed", r2.json().get("detail", ""))

            # Valid token is NOT consumed by a rejected WS origin handshake.
            r3 = self.client.post(
                "/api/widget/token",
                json={"language": "hi-IN", "niche": "dental_clinic", "parent_origin": self._CLINIC_ORIGIN},
                headers=self._prod_headers(origin=self._RAILWAY_ORIGIN, ip="203.0.113.14"),
            )
            self.assertEqual(r3.status_code, 200, r3.text)
            parsed = urlparse(r3.json()["ws_url"])
            ws_path = f"{parsed.path}?{parsed.query}"

            with self.client.websocket_connect(
                ws_path,
                headers=self._prod_headers(origin="https://evil.example", ip="203.0.113.14"),
            ) as ws:
                bad = ws.receive_json()
                self.assertEqual(bad.get("code"), 1008)
                self.assertIn("disallowed origin", bad.get("message", ""))

            with self.client.websocket_connect(
                f"{ws_path}&parent_origin=https%3A%2F%2Fevil.example",
                headers=self._prod_headers(origin=self._RAILWAY_ORIGIN, ip="203.0.113.14"),
            ) as ws:
                bad_parent = ws.receive_json()
                self.assertEqual(bad_parent.get("code"), 1008)
                self.assertIn("parent origin not allowed", bad_parent.get("message", ""))

            # Original valid handshake still succeeds because token was not burned.
            with self.client.websocket_connect(
                ws_path,
                headers=self._prod_headers(origin=self._RAILWAY_ORIGIN, ip="203.0.113.14"),
            ) as ws:
                ok = ws.receive_json()
                self.assertNotEqual(ok.get("code"), 1008, ok)
                self.assertIn("AI is not configured", ok.get("message", ""))
        finally:
            self._restore_env(saved)

    def test_oversized_turnstile_token_returns_422_detail(self):
        saved = self._with_env({"WIDGET_ALLOWED_ORIGINS": self._CLINIC_ORIGIN})
        try:
            r = self.client.post(
                "/api/widget/token",
                json={"turnstile_token": "x" * 5000, "language": "hi-IN"},
                headers=self._prod_headers(origin=self._RAILWAY_ORIGIN, ip="203.0.113.15"),
            )
            self.assertEqual(r.status_code, 422, r.text)
            self.assertIsInstance(r.json().get("detail"), list)
        finally:
            self._restore_env(saved)


# ---------------------------------------------------------------------------
# 9. Public widget text chat (POST /api/widget/chat + Voice | Chat tabs)
# ---------------------------------------------------------------------------
class TestWidgetChat(WidgetBase):
    _RAILWAY_HOST = "voicedesk-ai-production-15fd93fd.up.railway.app"
    _RAILWAY_ORIGIN = f"https://{_RAILWAY_HOST}"

    def _with_env(self, overrides: dict[str, str]):
        saved = {k: os.environ.get(k) for k in overrides}
        for k, v in overrides.items():
            os.environ[k] = v
        from app.config import get_settings

        get_settings.cache_clear()
        return saved

    def _restore_env(self, saved: dict[str, str | None]) -> None:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        from app.config import get_settings

        get_settings.cache_clear()

    def _fake_gemini(self, reply: str = "नमस्ते, रूट कैनाल का खर्च ₹3,500 – ₹8,000 है।", lead_calls=None):
        async def _stub(s, user_text, history, *, niche_id, business_name=None, language="hi-IN"):
            return {
                "provider": "gemini",
                "model": "gemini-test",
                "niche": niche_id,
                "language": language,
                "business_name": business_name or "VoiceDesk Dental Clinic",
                "reply": reply,
                "lead_calls": list(lead_calls or []),
            }

        return _stub

    def test_allowed_origin_returns_ai_reply(self):
        saved = self._with_env({"GEMINI_API_KEY": "test-gemini-key"})
        try:
            with mock.patch("app.main._test_chat_gemini", new=self._fake_gemini()) as _m:
                r = self.client.post(
                    "/api/widget/chat",
                    json={
                        "message": "रूट कैनाल का खर्च कितना है?",
                        "niche": "dental_clinic",
                        "language": "hi-IN",
                    },
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.1"},
                )
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertTrue(body.get("ok"))
            self.assertEqual(body.get("niche"), "dental")
            self.assertEqual(body.get("language"), "hi-IN")
            self.assertIn("रूट कैनाल", body.get("reply", ""))
            self.assertTrue(body.get("chat_session_token"))
            self.assertEqual(body.get("chat_token"), body.get("chat_session_token"))
            self.assertTrue(body.get("call_id"))
            self.assertEqual(r.headers.get("access-control-allow-origin"), _ALLOWED_ORIGIN)
        finally:
            self._restore_env(saved)

    def test_self_iframe_origin_with_allowed_and_disallowed_parent_origin(self):
        saved = self._with_env({"GEMINI_API_KEY": "test-gemini-key"})
        try:
            with mock.patch("app.main._test_chat_gemini", new=self._fake_gemini("Sure, we are open 10 AM to 8 PM.")):
                ok_resp = self.client.post(
                    "/api/widget/chat",
                    json={
                        "message": "What are your timings?",
                        "niche": "dental_clinic",
                        "language": "en-IN",
                        "parent_origin": _ALLOWED_ORIGIN,
                    },
                    headers={
                        "Host": self._RAILWAY_HOST,
                        "X-Forwarded-Proto": "https",
                        "Origin": self._RAILWAY_ORIGIN,
                        "X-Forwarded-For": "40.0.0.2",
                    },
                )
                self.assertEqual(ok_resp.status_code, 200, ok_resp.text)
                self.assertTrue(ok_resp.json().get("ok"))

            bad_parent = self.client.post(
                "/api/widget/chat",
                json={
                    "message": "Hi",
                    "niche": "dental_clinic",
                    "parent_origin": _DISALLOWED_ORIGIN,
                },
                headers={
                    "Host": self._RAILWAY_HOST,
                    "X-Forwarded-Proto": "https",
                    "Origin": self._RAILWAY_ORIGIN,
                    "X-Forwarded-For": "40.0.0.3",
                },
            )
            self.assertEqual(bad_parent.status_code, 403, bad_parent.text)
            self.assertIn("parent origin not allowed", bad_parent.json().get("detail", ""))
        finally:
            self._restore_env(saved)

    def test_disallowed_and_missing_origin_403(self):
        saved = self._with_env({"GEMINI_API_KEY": "test-gemini-key"})
        try:
            r1 = self.client.post(
                "/api/widget/chat",
                json={"message": "Hello", "niche": "dental_clinic"},
                headers={"origin": _DISALLOWED_ORIGIN},
            )
            self.assertEqual(r1.status_code, 403, r1.text)
            self.assertFalse(r1.json().get("ok"))

            r2 = self.client.post(
                "/api/widget/chat",
                json={"message": "Hello", "niche": "dental_clinic"},
            )
            self.assertEqual(r2.status_code, 403, r2.text)

            pre_bad = self.client.options(
                "/api/widget/chat",
                headers={"origin": _DISALLOWED_ORIGIN},
            )
            self.assertEqual(pre_bad.status_code, 403)

            pre_ok = self.client.options(
                "/api/widget/chat",
                headers={"origin": _ALLOWED_ORIGIN},
            )
            self.assertEqual(pre_ok.status_code, 204)
            self.assertEqual(pre_ok.headers.get("access-control-allow-origin"), _ALLOWED_ORIGIN)
        finally:
            self._restore_env(saved)

    def test_rate_limit_21st_message_429(self):
        saved = self._with_env({"GEMINI_API_KEY": "test-gemini-key"})
        try:
            with mock.patch("app.main._test_chat_gemini", new=self._fake_gemini("Hello!")):
                for i in range(20):
                    r = self.client.post(
                        "/api/widget/chat",
                        json={"message": f"msg {i + 1}", "niche": "dental_clinic", "language": "en-IN"},
                        headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.40.40.40"},
                    )
                    self.assertEqual(r.status_code, 200, f"message {i + 1} failed: {r.text}")

                r21 = self.client.post(
                    "/api/widget/chat",
                    json={"message": "msg 21", "niche": "dental_clinic", "language": "en-IN"},
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.40.40.40"},
                )
                self.assertEqual(r21.status_code, 429, f"21st message should be 429: {r21.text}")
                self.assertTrue(r21.headers.get("retry-after"))

                # Different IP still has full quota.
                other_ip = self.client.post(
                    "/api/widget/chat",
                    json={"message": "hi from other ip", "niche": "dental_clinic", "language": "en-IN"},
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.40.40.41"},
                )
                self.assertEqual(other_ip.status_code, 200, other_ip.text)
        finally:
            self._restore_env(saved)

    def test_lead_saved_with_website_widget_chat_source_and_fallback_reply(self):
        from app import db as app_db

        saved = self._with_env({"GEMINI_API_KEY": "test-gemini-key"})
        try:
            lead_call = [
                {
                    "name": "save_lead",
                    "args": {
                        "niche": "dental",
                        "business_name": "VoiceDesk Dental Clinic",
                        "name": "Priya Deshmukh",
                        "phone": "9876543210",
                        "requirement": "Root Canal",
                        "preferred_slot": "Tomorrow 5 PM",
                        "notes": "Mild tooth pain",
                    },
                }
            ]
            # Simulate Gemini calling save_lead with empty text part.
            with mock.patch("app.main._test_chat_gemini", new=self._fake_gemini("", lead_calls=lead_call)):
                r = self.client.post(
                    "/api/widget/chat",
                    json={
                        "message": "मला उद्या ५ वाजता रूट कैनाल अपॉइंटमेंट हवी आहे, प्रिया देशमुख 9876543210",
                        "niche": "dental_clinic",
                        "language": "mr-IN",
                    },
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.9"},
                )
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertTrue(body.get("lead_saved"))
            self.assertTrue(body.get("reply"), "expected polite confirmation reply when tool returns no text")
            self.assertIn("Priya Deshmukh", body["reply"])
            self.assertEqual(body["saved_leads"][0]["source"], "website_widget_chat")

            stored = app_db.get_lead(body["saved_leads"][0]["id"])
            self.assertIsNotNone(stored)
            self.assertEqual(stored["source"], "website_widget_chat")
            self.assertEqual(stored["name"], "Priya Deshmukh")
            self.assertEqual(stored["phone"], "9876543210")
            self.assertEqual(stored["requirement"], "Root Canal")
            self.assertEqual(stored["preferred_slot"], "Tomorrow 5 PM")
        finally:
            self._restore_env(saved)

    def test_multi_turn_history_and_turnstile_session_reuse(self):
        saved = self._with_env(
            {
                "GEMINI_API_KEY": "test-gemini-key",
                "TURNSTILE_SITE_KEY": "0x4AAAAAAA_site_key",
                "TURNSTILE_SECRET_KEY": "0x4AAAAAAA_secret_key",
            }
        )
        seen_histories: list[list[dict[str, str]]] = []

        async def _capture(s, user_text, history, *, niche_id, business_name=None, language="hi-IN"):
            seen_histories.append([dict(h) for h in history])
            return {
                "provider": "gemini",
                "model": "gemini-test",
                "niche": niche_id,
                "language": language,
                "business_name": business_name or "VoiceDesk Dental Clinic",
                "reply": f"Echo: {user_text}",
                "lead_calls": [],
            }

        try:
            # Missing Turnstile token on first message (with Turnstile enabled) -> 403.
            with mock.patch("app.security.verify_turnstile", return_value=(False, "missing turnstile token")):
                r0 = self.client.post(
                    "/api/widget/chat",
                    json={"message": "Hi", "niche": "dental_clinic", "language": "en-IN"},
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.15"},
                )
            self.assertEqual(r0.status_code, 403, r0.text)

            # Valid Turnstile on turn 1 returns reply + HMAC-signed chat_session_token.
            with (
                mock.patch("app.security.verify_turnstile", return_value=(True, "")) as vt,
                mock.patch("app.main._test_chat_gemini", new=_capture),
            ):
                r1 = self.client.post(
                    "/api/widget/chat",
                    json={
                        "message": "Do you do cleaning?",
                        "niche": "dental_clinic",
                        "language": "en-IN",
                        "turnstile_token": "valid-ts-tok",
                    },
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.15"},
                )
            vt.assert_called_once()
            self.assertEqual(r1.status_code, 200, r1.text)
            r1_body = r1.json()
            self.assertEqual(r1_body.get("reply"), "Echo: Do you do cleaning?")
            chat_session_token = r1_body["chat_session_token"]
            self.assertTrue(chat_session_token)
            self.assertEqual(r1_body.get("chat_token"), chat_session_token)

            # Turn 2 with chat_session_token succeeds without Turnstile, preserving turn 1 history.
            with (
                mock.patch("app.security.verify_turnstile", side_effect=AssertionError("should not re-verify Turnstile")),
                mock.patch("app.main._test_chat_gemini", new=_capture),
            ):
                r2 = self.client.post(
                    "/api/widget/chat",
                    json={
                        "message": "How much does it cost?",
                        "chat_session_token": chat_session_token,
                    },
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.15"},
                )
            self.assertEqual(r2.status_code, 200, r2.text)
            self.assertEqual(r2.json().get("reply"), "Echo: How much does it cost?")
            self.assertEqual(len(seen_histories), 2)
            self.assertEqual(seen_histories[0], [])
            self.assertEqual(
                seen_histories[1],
                [
                    {"role": "user", "content": "Do you do cleaning?"},
                    {"role": "assistant", "content": "Echo: Do you do cleaning?"},
                ],
            )

            # Same chat_session_token from a different IP -> 403 session_expired.
            r_ip = self.client.post(
                "/api/widget/chat",
                json={"message": "Hijack?", "chat_session_token": chat_session_token},
                headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.99"},
            )
            self.assertEqual(r_ip.status_code, 403, r_ip.text)
            self.assertEqual(r_ip.json().get("code"), "session_expired")

            # Same chat_session_token from a different allowed origin -> 403 session_expired.
            r_origin = self.client.post(
                "/api/widget/chat",
                json={"message": "Wrong origin?", "chat_session_token": chat_session_token},
                headers={"origin": _ALLOWED_ORIGIN_2, "x-forwarded-for": "40.0.0.15"},
            )
            self.assertEqual(r_origin.status_code, 403, r_origin.text)
            self.assertEqual(r_origin.json().get("code"), "session_expired")

            # Tampered signature on chat_session_token -> 403.
            flipped_char = "0" if chat_session_token[-1] != "0" else "1"
            tampered_token = chat_session_token[:-1] + flipped_char
            r_tampered = self.client.post(
                "/api/widget/chat",
                json={"message": "Tampered?", "chat_session_token": tampered_token},
                headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.15"},
            )
            self.assertEqual(r_tampered.status_code, 403, r_tampered.text)
            self.assertEqual(r_tampered.json().get("code"), "session_expired")

            # Forged chat_session_token -> 403.
            r_bad = self.client.post(
                "/api/widget/chat",
                json={"message": "Forged?", "chat_session_token": "chat|forged.0000"},
                headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.15"},
            )
            self.assertEqual(r_bad.status_code, 403, r_bad.text)

            # Expired chat_session_token (> 30 minutes old) -> 403 session_expired.
            future_now = time.time() + security.WIDGET_CHAT_SESSION_TTL_SEC + 5
            with mock.patch("app.security.time.time", return_value=future_now):
                r_expired = self.client.post(
                    "/api/widget/chat",
                    json={"message": "Expired?", "chat_session_token": chat_session_token},
                    headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.15"},
                )
            self.assertEqual(r_expired.status_code, 403, r_expired.text)
            self.assertEqual(r_expired.json().get("code"), "session_expired")
        finally:
            self._restore_env(saved)

    def test_whitespace_and_unknown_niche_400(self):
        saved = self._with_env({"GEMINI_API_KEY": "test-gemini-key"})
        try:
            r_ws = self.client.post(
                "/api/widget/chat",
                json={"message": "   ", "niche": "dental_clinic"},
                headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.20"},
            )
            self.assertEqual(r_ws.status_code, 400, r_ws.text)

            r_niche = self.client.post(
                "/api/widget/chat",
                json={"message": "Hello", "niche": "unknown_xyz"},
                headers={"origin": _ALLOWED_ORIGIN, "x-forwarded-for": "40.0.0.20"},
            )
            self.assertEqual(r_niche.status_code, 400, r_niche.text)
        finally:
            self._restore_env(saved)

    def test_widget_frame_has_voice_and_chat_tabs_and_valid_js(self):
        r = self.client.get("/widget-frame")
        self.assertEqual(r.status_code, 200, r.text)
        html = r.text
        self.assertIn('id="tabVoice"', html)
        self.assertIn('id="tabChat"', html)
        self.assertIn('placeholder="Type your message..."', html)
        self.assertIn("/api/widget/chat", html)
        self.assertIn("switched_to_chat", html)
        self.assertIn("cleanupCallResources('switched_to_chat')", html)
        self.assertIn("chat_session_token", html)

        # Turnstile mount node sits at the root (outside .wf-body and both tab
        # panels) and never gets display: none in markup, CSS, or JS.
        ts_div_match = re.search(r'<div\s+id="turnstileWrap"[^>]*>', html)
        self.assertIsNotNone(ts_div_match, "expected #turnstileWrap element")
        self.assertNotRegex(ts_div_match.group(0), r'class="[^"]*\bhidden\b')
        self.assertNotRegex(ts_div_match.group(0), r'(?<!-)\bhidden(?:\s|=|>)')
        self.assertNotRegex(ts_div_match.group(0), r"display\s*:\s*none")
        self.assertGreater(
            html.index('id="turnstileWrap"'),
            html.index("</footer>"),
            "#turnstileWrap must be placed at the root outside .wf-body and Voice/Chat tabs",
        )
        # No CSS rule targeting #turnstileWrap may use display: none.
        for rule_match in re.finditer(r"(#turnstileWrap[^{]*)\{([^}]*)\}", html):
            self.assertNotRegex(
                rule_match.group(2),
                r"display\s*:\s*none",
                f"CSS rule {rule_match.group(1).strip()} must not set display: none on #turnstileWrap",
            )
        self.assertNotIn("el.tsWrap.classList.add('hidden')", html)
        self.assertNotIn("el.tsWrap.style.display", html)
        # No conflicting size option passed to Turnstile render; error codes logged.
        render_match = re.search(r"window\.turnstile\.render\([\s\S]*?\}\);", html)
        self.assertIsNotNone(render_match, "expected window.turnstile.render call")
        self.assertNotRegex(render_match.group(0), r"\bsize\s*:")
        self.assertIn("console.warn('[VoiceDesk] Turnstile error-callback:', errorCode)", html)
        self.assertIn("TURNSTILE_READY_TIMEOUT_MS = 10000", html)
        # User chat bubble must not be appended before /api/widget/chat succeeds.
        send_fn_match = re.search(r"async function sendChatMessage[\s\S]*?\n    function endCallOnClose", html)
        self.assertIsNotNone(send_fn_match)
        send_fn = send_fn_match.group(0)
        self.assertGreater(
            send_fn.index("appendChatBubble('user', message)"),
            send_fn.index("if (!r.ok || !body.ok)"),
            "appendChatBubble('user', message) should run only after a successful chat response",
        )

        node = shutil.which("node")
        if node is not None:
            match = re.search(r"<script>([\s\S]*?)</script>", html)
            self.assertIsNotNone(match)
            with tempfile.NamedTemporaryFile(suffix=".js", mode="w", encoding="utf-8", delete=False) as tmp:
                tmp.write(match.group(1))
                tmp_path = tmp.name
            try:
                proc = subprocess.run([node, "--check", tmp_path], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"inline JS syntax error:\n{proc.stderr}")
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
