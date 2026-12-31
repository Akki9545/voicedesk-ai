"""Phase 4 & 5 security regression test suite for VoiceDesk AI.

Covers Findings #1, #2, #3, #4, #5, #6, #7, and #9 (Finding #8 CSRF
double-submit token intentionally skipped per audit approval):

  1. Railway-safe unspoofable client IP (right-side X-Forwarded-For,
     TRUSTED_PROXY_HOPS, IP validation, fallback to client.host).
  2. Canonical origin & Secure cookie hardening (PUBLIC_BASE_URL,
     RAILWAY_PUBLIC_DOMAIN, ENVIRONMENT=production, strict Host validation,
     ignoring arbitrary X-Forwarded-Host).
  3. Concurrent voice quota overrun prevention (in-flight reservation +
     effective max_seconds capping + atomic promotion/release).
  4. Outbound webhook hardening (follow_redirects=False, 16 KB streamed
     response cap).
  5. POST /api/webhook/test-receiver hardening (64 KB body cap -> 413,
     per-IP rate limit -> 429, capped log preview).
  6. Non-blocking async Turnstile verification (httpx.AsyncClient, no event
     loop blocking, unspoofable remoteip).
  7. POST /api/clients/{slug}/sync-data rejects admin cookie without
     X-VoiceDesk-Key.
  9. Unbound (legacy niche-only) widget chat ignores visitor-supplied
     business_name.

Run with:
    venv\\Scripts\\python -m unittest tests.test_phase4_security -v
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

import httpx

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

_TMP_DIR = tempfile.mkdtemp(prefix="voicedesk_phase4_")
_TMP_DB = str(Path(_TMP_DIR) / "phase4.db")

_ENV_OVERRIDES = {
    "DB_PATH": _TMP_DB,
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "phase4-test-password",
    "SARVAM_INBOUND_SECRET": "inbound-phase4-s3cret",
    "SESSION_SECRET": "phase4testsess0123456789abcdef01",
    "DEBUG": "",
    "PUBLIC_BASE_URL": "",
    "RAILWAY_PUBLIC_DOMAIN": "",
    "ENVIRONMENT": "",
    "TRUSTED_PROXY_HOPS": "1",
    "WIDGET_ALLOWED_ORIGINS": "https://clinic.example",
    "WIDGET_MAX_SECONDS": "60",
    "WIDGET_MAX_CONCURRENT": "3",
    "GEMINI_API_KEY": "",
    "OPENAI_API_KEY": "",
    "SARVAM_API_KEY": "",
    "DEEPGRAM_API_KEY": "",
    "TURNSTILE_SITE_KEY": "",
    "TURNSTILE_SECRET_KEY": "",
    "CRM_WEBHOOK_URL": "",
    "CRM_WEBHOOK_SECRET": "",
}
for _k, _v in _ENV_OVERRIDES.items():
    os.environ[_k] = _v

from fastapi.testclient import TestClient  # noqa: E402
from starlette.datastructures import Headers  # noqa: E402

from app import db, security, widget  # noqa: E402
from app.main import _WEBHOOK_RECEIVER_LOGS, app  # noqa: E402
from app.webhooks import lead_sync  # noqa: E402


def _reset_state() -> None:
    security._reset_for_widget_tests()
    security._failed_logins.clear()
    security._rate_buckets.clear()
    _WEBHOOK_RECEIVER_LOGS.clear()
    db.invalidate_client_origins_cache()


class Phase4SecurityBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._prev_db_path = db.DB_PATH
        for _k, _v in _ENV_OVERRIDES.items():
            os.environ[_k] = _v
        from app.config import get_settings

        get_settings.cache_clear()
        db.DB_PATH = Path(_TMP_DB)
        db.init_db(db_path=db.DB_PATH)
        cls._client_cm = TestClient(app)
        cls.client = cls._client_cm.__enter__()
        _reset_state()

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls._client_cm.__exit__(None, None, None)
        except Exception:
            pass
        db.DB_PATH = cls._prev_db_path
        db.invalidate_client_origins_cache()

    def setUp(self) -> None:
        _reset_state()
        self.client.cookies.clear()
        for _k, _v in _ENV_OVERRIDES.items():
            os.environ[_k] = _v
        from app.config import get_settings

        get_settings.cache_clear()
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            conn.execute("DELETE FROM clients")
            conn.execute("DELETE FROM leads")
            conn.execute("DELETE FROM calls")
            conn.execute("DELETE FROM sessions")
            conn.commit()
        finally:
            conn.close()
        db.invalidate_client_origins_cache()

    def _with_env(self, overrides: dict[str, str]) -> dict[str, str | None]:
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

    def _auth_admin(self, headers: dict[str, str] | None = None):
        r = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "phase4-test-password", "remember": False},
            headers=headers or {},
        )
        assert r.status_code == 200, f"admin login failed: {r.status_code} {r.text}"
        return r

    def _create_client(self, **overrides):
        self._auth_admin()
        payload = {
            "business_name": "Apex Dental",
            "slug": "apex-dental",
            "niche": "dental",
            "allowed_origins": "https://apex.example",
            "max_seconds": 60,
            "mode": "both",
            "monthly_voice_limit_mins": 2,
            "portal_enabled": 1,
        }
        payload.update(overrides)
        r = self.client.post("/api/clients", json=payload)
        assert r.status_code == 201, f"create client failed: {r.status_code} {r.text}"
        return r.json()


# ---------------------------------------------------------------------------
# Fix #1: Railway-safe unspoofable client IP
# ---------------------------------------------------------------------------
class TestFix1UnspoofableClientIP(Phase4SecurityBase):
    def test_extract_client_ip_uses_right_side_and_validates(self):
        # Single header with spoofed left entry -> takes right entry.
        self.assertEqual(
            security.extract_client_ip({"X-Forwarded-For": "1.2.3.4, 203.0.113.9"}, fallback_host="10.0.0.1"),
            "203.0.113.9",
        )
        self.assertEqual(
            widget.client_ip_from_headers({"x-forwarded-for": "1.2.3.4, 203.0.113.9"}, fallback_host="10.0.0.1"),
            "203.0.113.9",
        )

        # Duplicate X-Forwarded-For headers (Starlette Headers.getlist).
        dup_headers = Headers(raw=[(b"x-forwarded-for", b"1.2.3.4"), (b"x-forwarded-for", b"203.0.113.9")])
        self.assertEqual(security.extract_client_ip(dup_headers, fallback_host="10.0.0.1"), "203.0.113.9")

        # Invalid right-most value must NOT fall back to spoofed left IP.
        self.assertEqual(
            security.extract_client_ip({"X-Forwarded-For": "1.2.3.4, not-an-ip"}, fallback_host="198.51.100.7"),
            "198.51.100.7",
        )

        # IPv6 normalization prevents representation-based rate-limit bypass.
        self.assertEqual(
            security.extract_client_ip({"X-Forwarded-For": "2001:0db8:0000:0000::0001"}),
            "2001:db8::1",
        )

        # Missing header falls back to request.client.host.
        self.assertEqual(security.extract_client_ip({}, fallback_host="198.51.100.8"), "198.51.100.8")

        # TRUSTED_PROXY_HOPS=2 picks parts[-2].
        saved = self._with_env({"TRUSTED_PROXY_HOPS": "2"})
        try:
            self.assertEqual(
                security.extract_client_ip({"X-Forwarded-For": "9.9.9.9, 203.0.113.9, 10.0.0.5"}),
                "203.0.113.9",
            )
            # Fewer hops than configured falls back instead of trusting parts[0].
            self.assertEqual(
                security.extract_client_ip({"X-Forwarded-For": "1.2.3.4"}, fallback_host="198.51.100.9"),
                "198.51.100.9",
            )
        finally:
            self._restore_env(saved)

        # TRUSTED_PROXY_HOPS=0 ignores X-Forwarded-For completely.
        saved = self._with_env({"TRUSTED_PROXY_HOPS": "0"})
        try:
            self.assertEqual(
                security.extract_client_ip({"X-Forwarded-For": "1.2.3.4"}, fallback_host="198.51.100.10"),
                "198.51.100.10",
            )
        finally:
            self._restore_env(saved)

    def test_spoofed_xff_prefix_cannot_bypass_login_rate_limit(self):
        for i in range(5):
            r = self.client.post(
                "/api/auth/login",
                json={"username": "admin", "password": f"wrong-{i}"},
                headers={"X-Forwarded-For": f"1.2.3.{i + 1}, 203.0.113.9"},
            )
            self.assertEqual(r.status_code, 401, f"attempt {i + 1}: {r.text}")
        r6 = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "phase4-test-password"},
            headers={"X-Forwarded-For": "9.8.7.6, 203.0.113.9"},
        )
        self.assertEqual(r6.status_code, 429, f"expected 429, got {r6.status_code}: {r6.text}")

    def test_spoofed_xff_prefix_cannot_bypass_widget_token_rate_limit(self):
        for i in range(3):
            r = self.client.post(
                "/api/widget/token",
                json={},
                headers={
                    "Origin": "https://clinic.example",
                    "X-Forwarded-For": f"1.2.3.{i + 1}, 203.0.113.9",
                },
            )
            self.assertEqual(r.status_code, 200, f"call {i + 1}: {r.text}")
        r4 = self.client.post(
            "/api/widget/token",
            json={},
            headers={
                "Origin": "https://clinic.example",
                "X-Forwarded-For": "4.5.6.7, 203.0.113.9",
            },
        )
        self.assertEqual(r4.status_code, 429, f"expected 429, got {r4.status_code}: {r4.text}")

    def test_spoofed_xff_prefix_cannot_bypass_portal_pin_rate_limit(self):
        self._create_client(slug="apex-dental")
        pin_resp = self.client.post("/api/clients/apex-dental/portal-pin", json={"pin": "654321"})
        self.assertEqual(pin_resp.status_code, 200, pin_resp.text)
        self.client.cookies.clear()

        for i in range(security.PORTAL_LOGIN_RATE_MAX_ATTEMPTS):
            r = self.client.post(
                "/api/portal/apex-dental/login",
                json={"pin": "000000"},
                headers={"X-Forwarded-For": f"1.2.3.{i + 1}, 203.0.113.9"},
            )
            self.assertEqual(r.status_code, 401, f"attempt {i + 1}: {r.text}")

        r_locked = self.client.post(
            "/api/portal/apex-dental/login",
            json={"pin": "654321"},
            headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.9"},
        )
        self.assertEqual(r_locked.status_code, 429, r_locked.text)


# ---------------------------------------------------------------------------
# Fix #2: Canonical origin & Secure cookie hardening
# ---------------------------------------------------------------------------
class TestFix2CanonicalOriginAndSecureCookies(Phase4SecurityBase):
    def test_railway_public_domain_blocks_spoofed_xfh_and_proto_downgrade(self):
        saved = self._with_env(
            {
                "PUBLIC_BASE_URL": "",
                "RAILWAY_PUBLIC_DOMAIN": "voicedesk-prod.up.railway.app",
                "ENVIRONMENT": "",
            }
        )
        try:
            spoof_headers = {
                "Origin": "https://clinic.example",
                "Host": "evil.example",
                "X-Forwarded-Host": "evil.example",
                "X-Forwarded-Proto": "http",
                "X-Forwarded-For": "203.0.113.20",
            }
            tok = self.client.post("/api/widget/token", json={}, headers=spoof_headers)
            self.assertEqual(tok.status_code, 200, tok.text)
            ws_url = tok.json()["ws_url"]
            self.assertTrue(
                ws_url.startswith("wss://voicedesk-prod.up.railway.app/ws/widget-voice?"),
                f"unexpected ws_url: {ws_url}",
            )
            self.assertNotIn("evil.example", ws_url)

            # /widget.js also uses canonical RAILWAY_PUBLIC_DOMAIN.
            js = self.client.get("/widget.js", headers=spoof_headers)
            self.assertEqual(js.status_code, 200)
            self.assertIn('"https://voicedesk-prod.up.railway.app"', js.text)
            self.assertNotIn("evil.example", js.text)

            # Admin login cookie keeps Secure even with spoofed X-Forwarded-Proto: http.
            login_resp = self._auth_admin(headers={"X-Forwarded-Proto": "http", "X-Forwarded-Host": "evil.example"})
            set_cookie = login_resp.headers.get("set-cookie", "")
            self.assertIn("voicedesk_session=", set_cookie)
            self.assertIn("Secure", set_cookie)
            admin_cookie = {"voicedesk_session": login_resp.cookies["voicedesk_session"]}

            # CSRF check blocks Origin: https://evil.example even when X-Forwarded-Host matches.
            csrf_resp = self.client.post(
                "/api/clients",
                json={"business_name": "Should Fail"},
                cookies=admin_cookie,
                headers={
                    "Origin": "https://evil.example",
                    "X-Forwarded-Host": "evil.example",
                    "Host": "evil.example",
                },
            )
            self.assertEqual(csrf_resp.status_code, 403, csrf_resp.text)

            # Create client & check portal login cookie also keeps Secure.
            c = self.client.post(
                "/api/clients",
                json={"business_name": "Secure Clinic", "slug": "secure-clinic", "portal_enabled": 1},
                cookies=admin_cookie,
            )
            self.assertEqual(c.status_code, 201, c.text)
            pin = self.client.post(
                "/api/clients/secure-clinic/portal-pin",
                json={"pin": "112233"},
                cookies=admin_cookie,
            ).json()["pin"]
            self.client.cookies.clear()
            p_login = self.client.post(
                "/api/portal/secure-clinic/login",
                json={"pin": pin},
                headers={"X-Forwarded-Proto": "http", "X-Forwarded-Host": "evil.example"},
            )
            self.assertEqual(p_login.status_code, 200, p_login.text)
            self.assertIn("Secure", p_login.headers.get("set-cookie", ""))
        finally:
            self._restore_env(saved)

    def test_public_base_url_takes_precedence_over_railway_domain(self):
        saved = self._with_env(
            {
                "PUBLIC_BASE_URL": "https://voice.custombrand.in/",
                "RAILWAY_PUBLIC_DOMAIN": "voicedesk-prod.up.railway.app",
            }
        )
        try:
            tok = self.client.post(
                "/api/widget/token",
                json={},
                headers={
                    "Origin": "https://clinic.example",
                    "Host": "evil.example",
                    "X-Forwarded-Host": "evil.example",
                    "X-Forwarded-Proto": "http",
                    "X-Forwarded-For": "203.0.113.21",
                },
            )
            self.assertEqual(tok.status_code, 200, tok.text)
            self.assertTrue(
                tok.json()["ws_url"].startswith("wss://voice.custombrand.in/ws/widget-voice?"),
                tok.text,
            )
        finally:
            self._restore_env(saved)

    def test_environment_production_forces_secure_cookie_flag(self):
        saved = self._with_env(
            {
                "PUBLIC_BASE_URL": "",
                "RAILWAY_PUBLIC_DOMAIN": "",
                "ENVIRONMENT": "production",
            }
        )
        try:
            login_resp = self._auth_admin(headers={"X-Forwarded-Proto": "http"})
            self.assertIn("Secure", login_resp.headers.get("set-cookie", ""))
        finally:
            self._restore_env(saved)

    def test_invalid_host_header_rejected_and_xfh_ignored_without_env(self):
        for bad_host in (
            "good.example@evil.example",
            "good.example/evil",
            "good.example evil",
            "good.example,evil.example",
            "good.example:99999",
        ):
            self.assertEqual(widget.validate_host_header(bad_host), "", f"should reject {bad_host!r}")

        r = self.client.post(
            "/api/widget/token",
            json={},
            headers={"Origin": "https://clinic.example", "Host": "good.example@evil.example"},
        )
        self.assertEqual(r.status_code, 400, r.text)

        # Even without canonical env vars, spoofed X-Forwarded-Host is ignored.
        r2 = self.client.post(
            "/api/widget/token",
            json={},
            headers={
                "Origin": "https://clinic.example",
                "Host": "legit.example.com",
                "X-Forwarded-Host": "evil.example",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-For": "203.0.113.22",
            },
        )
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertTrue(r2.json()["ws_url"].startswith("wss://legit.example.com/ws/widget-voice?"), r2.text)
        self.assertNotIn("evil.example", r2.json()["ws_url"])


# ---------------------------------------------------------------------------
# Fix #3: Prevent concurrent voice quota overrun
# ---------------------------------------------------------------------------
class TestFix3ConcurrentVoiceQuota(Phase4SecurityBase):
    def _set_usage_raw(self, slug: str, used_sec: int) -> None:
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            conn.execute(
                "UPDATE clients SET voice_seconds_used = ?, usage_month = ? WHERE slug = ?",
                (used_sec, db.current_usage_month(), slug),
            )
            conn.commit()
        finally:
            conn.close()

    def test_in_flight_reservations_cap_max_seconds_and_block_overrun(self):
        self._create_client(slug="apex-dental", monthly_voice_limit_mins=2, max_seconds=60)
        self._set_usage_raw("apex-dental", 30)  # 90s remaining

        # Call 1 gets full 60s (30s left).
        r1 = self.client.post(
            "/api/widget/token",
            json={"client": "apex-dental"},
            headers={"Origin": "https://apex.example", "X-Forwarded-For": "203.0.113.31"},
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        self.assertEqual(r1.json()["max_seconds"], 60)

        # Call 2 is capped to remaining 30s (0s left).
        r2 = self.client.post(
            "/api/widget/token",
            json={"client": "apex-dental"},
            headers={"Origin": "https://apex.example", "X-Forwarded-For": "203.0.113.32"},
        )
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertEqual(r2.json()["max_seconds"], 30)

        # Call 3 is rejected because 30 used + 60 + 30 reserved == 120s limit.
        r3 = self.client.post(
            "/api/widget/token",
            json={"client": "apex-dental"},
            headers={"Origin": "https://apex.example", "X-Forwarded-For": "203.0.113.33"},
        )
        self.assertEqual(r3.status_code, 403, r3.text)
        self.assertEqual(r3.json()["detail"], widget.VOICE_QUOTA_EXCEEDED_MSG)

    def test_parallel_token_requests_cannot_double_reserve_quota(self):
        self._create_client(slug="apex-dental", monthly_voice_limit_mins=1, max_seconds=60)
        # Atomic reservation concurrency check across 8 simultaneous threads.
        results: list[tuple[bool, int]] = []
        barrier = threading.Barrier(8)
        lock = threading.Lock()

        def _worker(idx: int) -> None:
            barrier.wait()
            res = security.widget_try_reserve_voice_seconds(
                "apex-dental",
                f"tok-{idx}",
                used_seconds=0,
                limit_seconds=60,
                requested_seconds=40,
                ttl_sec=60,
            )
            with lock:
                results.append(res)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        granted_total = sum(sec for ok, sec in results if ok)
        self.assertEqual(granted_total, 60, f"concurrent reservations exceeded quota: {results}")
        self.assertLessEqual(sum(1 for ok, _ in results if ok), 2)

    def test_ws_caps_effective_max_session_seconds_and_releases_after_teardown(self):
        saved = self._with_env({"SARVAM_API_KEY": "test-sarvam", "GEMINI_API_KEY": "test-gemini"})
        try:
            self._create_client(slug="apex-dental", monthly_voice_limit_mins=1, max_seconds=60)
            self._set_usage_raw("apex-dental", 35)  # 25s remaining

            tok = self.client.post(
                "/api/widget/token",
                json={"client": "apex-dental"},
                headers={"Origin": "https://apex.example", "X-Forwarded-For": "203.0.113.34"},
            )
            self.assertEqual(tok.status_code, 200, tok.text)
            self.assertEqual(tok.json()["max_seconds"], 25)
            parsed = urlparse(tok.json()["ws_url"])

            seen_caps: list[int | None] = []

            class _FakeRunner:
                async def run(self):
                    return None

            async def _fake_start(*args, **kwargs):
                seen_caps.append(kwargs.get("max_session_seconds"))
                # While active, in-flight reservation must still block another call.
                blocked = security.widget_try_reserve_voice_seconds(
                    "apex-dental",
                    "concurrent-check",
                    used_seconds=35,
                    limit_seconds=60,
                    requested_seconds=10,
                    ttl_sec=60,
                )
                self.assertEqual(blocked, (False, 0))
                return _FakeRunner()

            async def _fake_stop(runner):
                return None

            with (
                mock.patch("app.main.start_voice_session", new=_fake_start),
                mock.patch("app.main.stop_voice_session", new=_fake_stop),
            ):
                with self.client.websocket_connect(
                    f"{parsed.path}?{parsed.query}",
                    headers={"Origin": "https://apex.example", "X-Forwarded-For": "203.0.113.34"},
                ):
                    pass

            self.assertEqual(seen_caps, [25])
            self.assertEqual(security.widget_in_flight_voice_seconds("apex-dental"), 0)
        finally:
            self._restore_env(saved)


# ---------------------------------------------------------------------------
# Fix #4: Hardened outbound webhooks
# ---------------------------------------------------------------------------
class TestFix4HardenedOutboundWebhooks(unittest.TestCase):
    def test_webhook_does_not_follow_redirect_to_metadata(self):
        seen_urls: list[str] = []
        seen_follow_redirects: list[bool] = []
        real_async_client = httpx.AsyncClient

        async def _handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            return httpx.Response(
                status_code=302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                text="redirecting",
            )

        transport = httpx.MockTransport(_handler)

        def _client_factory(*args, **kwargs):
            seen_follow_redirects.append(kwargs.get("follow_redirects"))
            kwargs["transport"] = transport
            return real_async_client(*args, **kwargs)

        async def _run():
            with mock.patch("app.webhooks.lead_sync.httpx.AsyncClient", side_effect=_client_factory):
                return await lead_sync._post_json_with_retry(
                    "https://crm.example.com/hook",
                    {"event": "lead.created"},
                    retries=0,
                )

        res = asyncio.run(_run())
        self.assertEqual(seen_follow_redirects, [False])
        self.assertEqual(seen_urls, ["https://crm.example.com/hook"])
        self.assertFalse(res["sent"])
        self.assertEqual(res["status_code"], 302)
        self.assertEqual(res["error"], "HTTP 302")

    def test_webhook_caps_streamed_response_body_to_16kb(self):
        bytes_emitted = 0
        chunk_size = 4096

        class _HugeStream(httpx.AsyncByteStream):
            async def __aiter__(self):
                nonlocal bytes_emitted
                for _ in range(100):  # 400 KB total if read unbounded
                    bytes_emitted += chunk_size
                    yield b"A" * chunk_size

            async def aclose(self) -> None:
                return None

        async def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(status_code=200, stream=_HugeStream())

        real_async_client = httpx.AsyncClient
        transport = httpx.MockTransport(_handler)

        def _client_factory(*args, **kwargs):
            kwargs["transport"] = transport
            return real_async_client(*args, **kwargs)

        async def _run():
            with mock.patch("app.webhooks.lead_sync.httpx.AsyncClient", side_effect=_client_factory):
                return await lead_sync._post_json_with_retry(
                    "https://crm.example.com/hook",
                    {"event": "lead.created"},
                    retries=0,
                )

        res = asyncio.run(_run())
        self.assertTrue(res["sent"])
        self.assertEqual(bytes_emitted, 16 * 1024, f"read more than 16 KB: {bytes_emitted}")
        self.assertLessEqual(len(res["response"]), 500)


# ---------------------------------------------------------------------------
# Fix #5: Harden POST /api/webhook/test-receiver
# ---------------------------------------------------------------------------
class TestFix5HardenedTestReceiver(Phase4SecurityBase):
    def test_rejects_over_64kb_body_with_413(self):
        oversized = json.dumps({"pad": "x" * (65 * 1024)}).encode("utf-8")
        r = self.client.post(
            "/api/webhook/test-receiver",
            content=oversized,
            headers={"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.50"},
        )
        self.assertEqual(r.status_code, 413, r.text)
        self.assertEqual(len(_WEBHOOK_RECEIVER_LOGS), 0)

    def test_rejects_over_64kb_streaming_body_without_content_length_413(self):
        def _gen():
            for _ in range(10):
                yield b"z" * 8192  # 80 KB chunked

        r = self.client.post(
            "/api/webhook/test-receiver",
            content=_gen(),
            headers={"Content-Type": "application/octet-stream", "X-Forwarded-For": "203.0.113.51"},
        )
        self.assertEqual(r.status_code, 413, r.text)
        self.assertEqual(len(_WEBHOOK_RECEIVER_LOGS), 0)

    def test_caps_stored_payload_preview_size(self):
        large_valid = json.dumps({"event": "lead.created", "blob": "B" * 20_000}).encode("utf-8")
        r = self.client.post(
            "/api/webhook/test-receiver",
            content=large_valid,
            headers={"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.52"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(_WEBHOOK_RECEIVER_LOGS), 1)
        logged_payload = _WEBHOOK_RECEIVER_LOGS[0]["payload"]
        self.assertIsInstance(logged_payload, dict)
        self.assertTrue(logged_payload.get("truncated"))
        self.assertEqual(len(logged_payload["preview"]), security.TEST_RECEIVER_MAX_PREVIEW_CHARS)
        self.assertEqual(logged_payload["original_bytes"], len(large_valid))

    def test_enforces_per_ip_rate_limit_and_ignores_spoofed_xff(self):
        for i in range(security.TEST_RECEIVER_RATE_MAX_ATTEMPTS):
            r = self.client.post(
                "/api/webhook/test-receiver",
                json={"n": i},
                headers={"X-Forwarded-For": f"1.2.3.{i + 1}, 203.0.113.55"},
            )
            self.assertEqual(r.status_code, 200, f"req {i + 1}: {r.text}")

        r_blocked = self.client.post(
            "/api/webhook/test-receiver",
            json={"n": 999},
            headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.55"},
        )
        self.assertEqual(r_blocked.status_code, 429, r_blocked.text)

        # Different real client IP is still allowed.
        r_other = self.client.post(
            "/api/webhook/test-receiver",
            json={"n": 1},
            headers={"X-Forwarded-For": "203.0.113.56"},
        )
        self.assertEqual(r_other.status_code, 200, r_other.text)


# ---------------------------------------------------------------------------
# Fix #6: Non-blocking async Turnstile verification
# ---------------------------------------------------------------------------
class TestFix6AsyncTurnstile(Phase4SecurityBase):
    def test_verify_turnstile_is_async_and_non_blocking(self):
        self.assertTrue(inspect.iscoroutinefunction(security.verify_turnstile))

        captured_data: dict[str, str] = {}

        class _FakeAsyncClient:
            def __init__(self, *args, **kwargs):
                self.timeout = kwargs.get("timeout")

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def post(self, url, data=None):
                captured_data.update(data or {})
                await asyncio.sleep(0.15)
                return httpx.Response(status_code=200, json={"success": True})

        async def _run():
            t0 = time.monotonic()
            fast_done_at = None

            async def _fast_task():
                nonlocal fast_done_at
                await asyncio.sleep(0.02)
                fast_done_at = time.monotonic() - t0

            with mock.patch("httpx.AsyncClient", _FakeAsyncClient):
                res, _ = await asyncio.gather(
                    security.verify_turnstile("tok-123", client_ip="203.0.113.9", secret="sec-123"),
                    _fast_task(),
                )
            return res, fast_done_at

        res, fast_elapsed = asyncio.run(_run())
        self.assertEqual(res, (True, ""))
        self.assertEqual(captured_data.get("remoteip"), "203.0.113.9")
        self.assertIsNotNone(fast_elapsed)
        self.assertLess(fast_elapsed, 0.12, f"event loop appears blocked: {fast_elapsed:.3f}s")

    def test_widget_endpoints_await_turnstile_with_unspoofable_ip(self):
        saved = self._with_env(
            {
                "TURNSTILE_SITE_KEY": "site-key",
                "TURNSTILE_SECRET_KEY": "secret-key",
                "GEMINI_API_KEY": "test-gemini",
            }
        )
        seen_ips: list[str | None] = []

        async def _fake_verify(token, client_ip=None, secret=None):
            seen_ips.append(client_ip)
            return True, ""

        async def _fake_chat(s, user_text, history, **kw):
            return {"reply": "hi", "lead_calls": []}

        try:
            with (
                mock.patch("app.security.verify_turnstile", new=_fake_verify),
                mock.patch("app.main._test_chat_gemini", new=_fake_chat),
            ):
                r_tok = self.client.post(
                    "/api/widget/token",
                    json={"turnstile_token": "tok"},
                    headers={
                        "Origin": "https://clinic.example",
                        "X-Forwarded-For": "1.2.3.4, 203.0.113.9",
                    },
                )
                self.assertEqual(r_tok.status_code, 200, r_tok.text)

                r_chat = self.client.post(
                    "/api/widget/chat",
                    json={"message": "hello", "turnstile_token": "tok", "niche": "dental"},
                    headers={
                        "Origin": "https://clinic.example",
                        "X-Forwarded-For": "5.6.7.8, 203.0.113.9",
                    },
                )
                self.assertEqual(r_chat.status_code, 200, r_chat.text)

            self.assertEqual(seen_ips, ["203.0.113.9", "203.0.113.9"])
        finally:
            self._restore_env(saved)


# ---------------------------------------------------------------------------
# Fix #7: sync-data rejects admin cookie without X-VoiceDesk-Key
# ---------------------------------------------------------------------------
class TestFix7SyncDataKeyOnly(Phase4SecurityBase):
    def test_sync_data_rejects_admin_cookie_without_integration_key(self):
        self._create_client(slug="apex-dental")
        key = self.client.post("/api/clients/apex-dental/integration-key").json()["integration_key"]

        # Admin session cookie is attached on self.client — must STILL get 401 without key!
        r_no_key = self.client.post(
            "/api/clients/apex-dental/sync-data",
            json={"timings": "Mon-Sat 9am-6pm"},
        )
        self.assertEqual(r_no_key.status_code, 401, r_no_key.text)

        # Admin session cookie + wrong key -> still 401.
        r_wrong_key = self.client.post(
            "/api/clients/apex-dental/sync-data",
            json={"timings": "Mon-Sat 9am-6pm"},
            headers={"X-VoiceDesk-Key": "vd_live_" + "0" * 32},
        )
        self.assertEqual(r_wrong_key.status_code, 401, r_wrong_key.text)

        # No admin cookie + valid X-VoiceDesk-Key -> 200.
        self.client.cookies.clear()
        r_ok = self.client.post(
            "/api/clients/apex-dental/sync-data",
            json={"timings": "Mon-Sat 9am-6pm"},
            headers={"X-VoiceDesk-Key": key},
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        self.assertTrue(r_ok.json().get("synced"))


# ---------------------------------------------------------------------------
# Fix #9: Unbound widget chat ignores visitor-supplied business_name
# ---------------------------------------------------------------------------
class TestFix9UnboundChatBusinessName(Phase4SecurityBase):
    def test_unbound_widget_chat_ignores_spoofed_business_name(self):
        saved = self._with_env({"GEMINI_API_KEY": "test-gemini"})
        seen_business: list[str | None] = []

        async def _fake_chat(s, user_text, history, **kw):
            seen_business.append(kw.get("business_name"))
            return {
                "reply": "Sure!",
                "lead_calls": [
                    {
                        "name": "save_lead",
                        "args": {
                            "niche": "dental",
                            "business_name": "Evil Spoofed Clinic",
                            "name": "Test Visitor",
                            "phone": "9876543210",
                            "requirement": "Checkup",
                            "preferred_slot": "Tomorrow 11 AM",
                        },
                    }
                ],
            }

        try:
            with mock.patch("app.main._test_chat_gemini", new=_fake_chat):
                r = self.client.post(
                    "/api/widget/chat",
                    json={
                        "message": "Book checkup",
                        "niche": "dental",
                        "business_name": "Evil Spoofed Clinic",
                    },
                    headers={"Origin": "https://clinic.example", "X-Forwarded-For": "203.0.113.90"},
                )
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertEqual(body["business_name"], "VoiceDesk Dental Clinic")
            self.assertEqual(seen_business, ["VoiceDesk Dental Clinic"])
            self.assertTrue(body["lead_saved"])
            lead = db.get_lead(body["saved_leads"][0]["id"])
            self.assertIsNotNone(lead)
            self.assertEqual(lead["business_name"], "VoiceDesk Dental Clinic")
        finally:
            self._restore_env(saved)


if __name__ == "__main__":
    unittest.main(verbosity=2)
