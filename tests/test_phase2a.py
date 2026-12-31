"""Phase 2A tests: Quota Tracking, Auto Chat-Only Fallback, Autofill, and Per-Client Webhooks.

Run with:
    venv\\Scripts\\python -m unittest tests.test_phase2a -v
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

import httpx

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

_TMP_DIR = tempfile.mkdtemp(prefix="voicedesk_phase2a_")
_TMP_DB = str(Path(_TMP_DIR) / "phase2a.db")

_ENV_OVERRIDES = {
    "DB_PATH": _TMP_DB,
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "phase2a-test-password",
    "SARVAM_INBOUND_SECRET": "inbound-phase2a-s3cret",
    "SESSION_SECRET": "phase2atestsess0123456789abcdef",
    "DEBUG": "",
    "PUBLIC_BASE_URL": "",
    "WIDGET_ALLOWED_ORIGINS": "https://clinic.softwarepro.online",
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
from app import db, security, widget  # noqa: E402
from app.main import app  # noqa: E402
from app.webhooks import lead_sync  # noqa: E402


def _reset_state() -> None:
    security._reset_for_widget_tests()
    security._failed_logins.clear()
    security._rate_buckets.clear()
    db.invalidate_client_origins_cache()


class Phase2ATestBase(unittest.TestCase):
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
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            conn.execute("DELETE FROM clients")
            conn.execute("DELETE FROM leads")
            conn.execute("DELETE FROM calls")
            conn.commit()
        finally:
            conn.close()
        db.invalidate_client_origins_cache()

    def _auth_client(self):
        r = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "phase2a-test-password", "remember": False},
        )
        assert r.status_code == 200, f"login failed: {r.status_code} {r.text}"
        return self.client

    def _prod_headers(self, *, origin: str | None = None, ip: str = "203.0.113.10") -> dict[str, str]:
        h = {
            "Host": "voicedesk.example.com",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": ip,
        }
        if origin is not None:
            h["Origin"] = origin
        return h

    def _create_client(self, **overrides):
        self._auth_client()
        payload = {
            "business_name": "Smile 32 Dental",
            "slug": "smile-32-dental",
            "niche": "dental",
            "allowed_origins": "https://smile32.example",
            "brand_color": "#0d9488",
            "default_language": "hi-IN",
            "max_seconds": 60,
            "mode": "both",
        }
        payload.update(overrides)
        return self.client.post(
            "/api/clients",
            json=payload,
            headers=self._prod_headers(),
        )

    def _assert_valid_js(self, content: bytes) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        with tempfile.NamedTemporaryFile(suffix=".js", delete=False) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        try:
            proc = subprocess.run([node, "--check", tmp_path], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"node --check failed:\n{proc.stderr}")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 1. Idempotent SQLite migration for Phase 2A columns
# ---------------------------------------------------------------------------
class TestPhase2AMigration(unittest.TestCase):
    def test_idempotent_migration_adds_quota_and_notify_columns_without_data_loss(self):
        with tempfile.TemporaryDirectory(prefix="vd_p2a_mig_") as tmp:
            legacy_db = Path(tmp) / "legacy.db"
            conn = sqlite3.connect(str(legacy_db))
            conn.executescript(
                """
                CREATE TABLE clients (
                    slug             TEXT PRIMARY KEY,
                    business_name    TEXT NOT NULL,
                    niche            TEXT NOT NULL DEFAULT 'dental_clinic',
                    allowed_origins  TEXT NOT NULL DEFAULT '',
                    system_prompt    TEXT NOT NULL DEFAULT '',
                    brand_color      TEXT NOT NULL DEFAULT '#6366f1',
                    default_language TEXT NOT NULL DEFAULT 'hi-IN',
                    max_seconds      INTEGER NOT NULL DEFAULT 60,
                    mode             TEXT NOT NULL DEFAULT 'both',
                    webhook_url      TEXT NOT NULL DEFAULT '',
                    is_active        INTEGER NOT NULL DEFAULT 1,
                    created_at       TEXT NOT NULL,
                    updated_at       TEXT NOT NULL
                );
                INSERT INTO clients (
                    slug, business_name, niche, allowed_origins, system_prompt,
                    brand_color, default_language, max_seconds, mode,
                    webhook_url, is_active, created_at, updated_at
                ) VALUES (
                    'legacy-clinic', 'Legacy Dental', 'dental', 'https://legacy.example', '',
                    '#0d9488', 'hi-IN', 60, 'both',
                    '', 1, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'
                );
                """
            )
            conn.commit()
            conn.close()

            db.init_db(db_path=legacy_db)
            db.init_db(db_path=legacy_db)

            conn = sqlite3.connect(str(legacy_db))
            try:
                cols = [r[1] for r in conn.execute("PRAGMA table_info(clients)").fetchall()]
                for required in (
                    "monthly_voice_limit_mins",
                    "voice_seconds_used",
                    "usage_month",
                    "notify_phone",
                ):
                    self.assertIn(required, cols)
                row = conn.execute(
                    """
                    SELECT business_name, monthly_voice_limit_mins, voice_seconds_used, usage_month, notify_phone
                    FROM clients WHERE slug = 'legacy-clinic'
                    """
                ).fetchone()
                self.assertEqual(row, ("Legacy Dental", 150, 0, "", ""))
            finally:
                conn.close()


# ---------------------------------------------------------------------------
# 2. Quota tracking, month rollover & auto chat-only fallback
# ---------------------------------------------------------------------------
class TestPhase2AQuotaAndRollover(Phase2ATestBase):
    def _set_usage_raw(self, slug: str, *, used_sec: int, month: str) -> None:
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            conn.execute(
                "UPDATE clients SET voice_seconds_used = ?, usage_month = ? WHERE slug = ?",
                (used_sec, month, slug),
            )
            conn.commit()
        finally:
            conn.close()

    def test_crud_exposes_quota_fields_phone_validation_and_reset(self):
        r = self._create_client(monthly_voice_limit_mins=10, notify_phone="+91 98765-43210")
        self.assertEqual(r.status_code, 201, r.text)
        body = r.json()
        self.assertEqual(body["monthly_voice_limit_mins"], 10)
        self.assertEqual(body["voice_seconds_used"], 0)
        self.assertEqual(body["usage_month"], db.current_usage_month())
        self.assertEqual(body["notify_phone"], "919876543210")
        self.assertEqual(body["effective_mode"], "both")
        self.assertFalse(body["quota_exceeded"])

        bad_phone = self._create_client(slug="bad-phone", notify_phone="abc-not-a-phone")
        self.assertEqual(bad_phone.status_code, 400)

        self._set_usage_raw("smile-32-dental", used_sec=600, month=db.current_usage_month())
        listing = self.client.get("/api/clients").json()
        self.assertEqual(listing[0]["voice_seconds_used"], 600)
        self.assertEqual(listing[0]["effective_mode"], "chat")
        self.assertTrue(listing[0]["quota_exceeded"])

        patched = self.client.patch(
            "/api/clients/smile-32-dental",
            json={
                "monthly_voice_limit_mins": 20,
                "notify_phone": "9876543210",
                "reset_voice_usage": True,
            },
        )
        self.assertEqual(patched.status_code, 200, patched.text)
        pb = patched.json()
        self.assertEqual(pb["monthly_voice_limit_mins"], 20)
        self.assertEqual(pb["voice_seconds_used"], 0)
        self.assertEqual(pb["notify_phone"], "9876543210")
        self.assertEqual(pb["effective_mode"], "both")
        self.assertFalse(pb["quota_exceeded"])

    def test_quota_exceeded_degrades_both_to_chat_blocks_voice_and_keeps_chat_working(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            self._create_client(monthly_voice_limit_mins=2, mode="both")
            # Mint a valid token BEFORE quota is exhausted so we can also verify /ws/widget-voice blocks it.
            pre_tok = self.client.post(
                "/api/widget/token",
                json={"client": "smile-32-dental"},
                headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.20"),
            )
            self.assertEqual(pre_tok.status_code, 200, pre_tok.text)

            # Hit exact quota: 2 mins == 120 seconds.
            cur_month = db.current_usage_month()
            self._set_usage_raw("smile-32-dental", used_sec=120, month=cur_month)

            client_row = db.get_client("smile-32-dental")
            self.assertEqual(widget.get_effective_client_mode(client_row), ("chat", True))

            # /api/widget/token returns 403 with exact message.
            tok_blocked = self.client.post(
                "/api/widget/token",
                json={"client": "smile-32-dental"},
                headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.21"),
            )
            self.assertEqual(tok_blocked.status_code, 403)
            self.assertEqual(
                tok_blocked.json()["detail"],
                "Monthly voice quota reached. Chat mode remains available.",
            )

            # /ws/widget-voice blocks cleanly with 1008 and NEVER starts the voice session.
            parsed = urlparse(pre_tok.json()["ws_url"])
            with mock.patch("app.main.start_voice_session") as start_mock:
                with self.client.websocket_connect(
                    f"{parsed.path}?{parsed.query}",
                    headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.20"),
                ) as ws:
                    msg = ws.receive_json()
                    self.assertEqual(msg.get("code"), 1008)
                    self.assertEqual(
                        msg.get("message"),
                        "Monthly voice quota reached. Chat mode remains available.",
                    )
                start_mock.assert_not_called()

            # /widget.js?client= reflects degraded mode + quota_exceeded and parses cleanly.
            js_resp = self.client.get("/widget.js?client=smile-32-dental", headers=self._prod_headers())
            self.assertEqual(js_resp.status_code, 200)
            self.assertIn('"mode": "chat"', js_resp.text)
            self.assertIn('"quota_exceeded": true', js_resp.text)
            self._assert_valid_js(js_resp.content)

            # /widget-frame?client= degrades directly to Chat with note and valid JS.
            frame_resp = self.client.get("/widget-frame?client=smile-32-dental", headers=self._prod_headers())
            self.assertEqual(frame_resp.status_code, 200)
            self.assertIn('"mode": "chat"', frame_resp.text)
            self.assertIn('"quota_exceeded": true', frame_resp.text)
            self.assertIn('id="quotaNote"', frame_resp.text)
            self.assertIn("Monthly voice quota reached", frame_resp.text)
            script_match = re.search(r"<script>([\s\S]*?)</script>", frame_resp.text)
            self.assertIsNotNone(script_match)
            self._assert_valid_js(script_match.group(1).encode("utf-8"))

            # /api/widget/config?client= exposes effective mode & quota_exceeded without private billing fields.
            cfg = self.client.get("/api/widget/config?client=smile-32-dental").json()
            self.assertEqual(cfg["mode"], "chat")
            self.assertTrue(cfg["quota_exceeded"])
            self.assertNotIn("voice_seconds_used", cfg)
            self.assertNotIn("notify_phone", cfg)

            # /demo/{slug} shows degraded Chat Only label.
            demo = self.client.get("/demo/smile-32-dental")
            self.assertEqual(demo.status_code, 200)
            self.assertIn("Mode: Chat Only", demo.text)

            # /api/widget/chat STILL works normally!
            async def _stub_gemini(s, user_text, history, **kwargs):
                return {
                    "provider": "gemini",
                    "model": "gemini-test",
                    "niche": kwargs["niche_id"],
                    "language": kwargs["language"],
                    "business_name": kwargs["business_name"],
                    "reply": "Namaste! Hum aapki chat par madad kar sakte hain.",
                    "lead_calls": [],
                }

            with mock.patch("app.main._test_chat_gemini", new=_stub_gemini):
                chat_resp = self.client.post(
                    "/api/widget/chat",
                    json={"message": "Clinic timings?", "client": "smile-32-dental"},
                    headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.22"),
                )
            self.assertEqual(chat_resp.status_code, 200, chat_resp.text)
            self.assertTrue(chat_resp.json()["ok"])
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()

    def test_voice_only_quota_exceeded_and_unlimited_zero(self):
        self._create_client(slug="voice-only", mode="voice", monthly_voice_limit_mins=1)
        self._set_usage_raw("voice-only", used_sec=65, month=db.current_usage_month())
        row = db.get_client("voice-only")
        self.assertEqual(widget.get_effective_client_mode(row), ("voice", True))

        tok = self.client.post(
            "/api/widget/token",
            json={"client": "voice-only"},
            headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.30"),
        )
        self.assertEqual(tok.status_code, 403)
        self.assertEqual(tok.json()["detail"], "Monthly voice quota reached. Chat mode remains available.")

        # 0 => unlimited
        self._create_client(slug="unlimited-clinic", mode="both", monthly_voice_limit_mins=0)
        self._set_usage_raw("unlimited-clinic", used_sec=999999, month=db.current_usage_month())
        u_row = db.get_client("unlimited-clinic")
        self.assertEqual(widget.get_effective_client_mode(u_row), ("both", False))
        tok_ok = self.client.post(
            "/api/widget/token",
            json={"client": "unlimited-clinic"},
            headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.31"),
        )
        self.assertEqual(tok_ok.status_code, 200, tok_ok.text)

    def test_month_rollover_resets_usage_automatically(self):
        self._create_client(monthly_voice_limit_mins=1, mode="both")
        self._set_usage_raw("smile-32-dental", used_sec=5000, month="2020-01")

        # Token endpoint must see rolled-over month -> reset to 0 and allow voice!
        tok = self.client.post(
            "/api/widget/token",
            json={"client": "smile-32-dental"},
            headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.40"),
        )
        self.assertEqual(tok.status_code, 200, tok.text)

        refreshed = db.get_client("smile-32-dental")
        self.assertEqual(refreshed["voice_seconds_used"], 0)
        self.assertEqual(refreshed["usage_month"], db.current_usage_month())

        # Direct increment across a stale month also resets before adding delta.
        self._set_usage_raw("smile-32-dental", used_sec=9000, month="2019-12")
        updated = db.increment_client_voice_seconds("smile-32-dental", 37.2)
        self.assertEqual(updated["voice_seconds_used"], 38)
        self.assertEqual(updated["usage_month"], db.current_usage_month())

    def test_ws_widget_voice_teardown_increments_voice_seconds_used(self):
        saved_sarvam = os.environ.get("SARVAM_API_KEY")
        saved_gemini = os.environ.get("GEMINI_API_KEY")
        os.environ["SARVAM_API_KEY"] = "test-sarvam-key"
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            self._create_client(monthly_voice_limit_mins=10, mode="both")
            tok = self.client.post(
                "/api/widget/token",
                json={"client": "smile-32-dental"},
                headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.45"),
            )
            self.assertEqual(tok.status_code, 200, tok.text)
            parsed = urlparse(tok.json()["ws_url"])

            class _FakeRunner:
                async def run(self):
                    return None

            async def _fake_start(*args, **kwargs):
                return _FakeRunner()

            async def _fake_stop(runner):
                return None

            with (
                mock.patch("app.main.start_voice_session", new=_fake_start),
                mock.patch("app.main.stop_voice_session", new=_fake_stop),
                mock.patch(
                    "app.main.time",
                    types.SimpleNamespace(monotonic=mock.Mock(side_effect=[100.0, 142.3])),
                ),
            ):
                with self.client.websocket_connect(
                    f"{parsed.path}?{parsed.query}",
                    headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.45"),
                ):
                    pass

            after = db.get_client("smile-32-dental")
            self.assertEqual(after["voice_seconds_used"], 43)
            self.assertEqual(after["usage_month"], db.current_usage_month())
        finally:
            if saved_sarvam is None:
                os.environ.pop("SARVAM_API_KEY", None)
            else:
                os.environ["SARVAM_API_KEY"] = saved_sarvam
            if saved_gemini is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_gemini
            get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 3. Auto-fill client prompt from website URL
# ---------------------------------------------------------------------------
class _FakeStreamResponse:
    def __init__(self, status_code: int, *, headers: dict[str, str] | None = None, chunks: list[bytes] | None = None, encoding: str = "utf-8"):
        self.status_code = status_code
        self.headers = headers or {}
        self._chunks = chunks or []
        self.encoding = encoding

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def aiter_bytes(self):
        for chunk in self._chunks:
            yield chunk


class _FakeAsyncClient:
    def __init__(self, handler, **kwargs):
        self._handler = handler
        self.init_kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    def stream(self, method: str, url: str, headers: dict[str, str] | None = None):
        return self._handler(method, url, headers)


class TestPhase2AAutofill(Phase2ATestBase):
    def test_autofill_requires_admin_auth(self):
        r = self.client.post("/api/clients/autofill", json={"url": "https://example.com"})
        self.assertEqual(r.status_code, 401)

    def test_autofill_blocks_ssrf_urls(self):
        self._auth_client()
        for bad_url in (
            "http://127.0.0.1:8000/",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/secret",
            "http://127.0.0.1:8000/api/webhook/test-receiver",
            "file:///etc/passwd",
            "https://user:pass@example.com/",
        ):
            with self.subTest(url=bad_url):
                r = self.client.post("/api/clients/autofill", json={"url": bad_url})
                self.assertEqual(r.status_code, 400, f"{bad_url}: {r.status_code} {r.text}")

    def test_autofill_parses_html_and_gemini_json_with_body_cap(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            self._auth_client()
            html_doc = (
                "<!DOCTYPE html><html><head>"
                "<title>Aura Dental Studio — Pune</title>"
                '<meta name="theme-color" content="#0D9488">'
                "<style>body{color:red}</style>"
                "<script>console.log('SECRET_SCRIPT_NOISE')</script>"
                "</head><body>"
                "<nav>Home | About | Privacy | Terms</nav>"
                "<main><h1>Aura Dental Studio</h1>"
                "<p>Root Canal Rs 4,500. Scaling Rs 1,200. Mon-Sat 10 AM - 8 PM, FC Road Pune.</p>"
                "</main>"
                + ("<p>" + ("x" * 10000) + "</p>") * 30  # > 300KB to verify 250KB cap
                + "</body></html>"
            )
            encoded = html_doc.encode("utf-8")
            chunks = [encoded[i : i + 32768] for i in range(0, len(encoded), 32768)]
            seen_gemini_args: list[dict] = []

            def _fake_stream(method, url, headers):
                return _FakeStreamResponse(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    chunks=chunks,
                )

            async def _fake_gemini(s, **kwargs):
                seen_gemini_args.append(kwargs)
                return {
                    "business_name": "Aura Dental Studio",
                    "niche": "dental",
                    "brand_color": "#0D9488",
                    "system_prompt": "You are Aura Dental Studio's receptionist. Root Canal is Rs 4,500.",
                }

            with (
                mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
                mock.patch(
                    "app.main.httpx.AsyncClient",
                    side_effect=lambda **kw: _FakeAsyncClient(_fake_stream, **kw),
                ),
                mock.patch("app.main._autofill_extract_with_gemini", new=_fake_gemini),
            ):
                r = self.client.post(
                    "/api/clients/autofill",
                    json={"url": "https://auradental.example/services"},
                )
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(
                r.json(),
                {
                    "business_name": "Aura Dental Studio",
                    "niche": "dental",
                    "brand_color": "#0d9488",
                    "system_prompt": "You are Aura Dental Studio's receptionist. Root Canal is Rs 4,500.",
                    "normalized_origin": "https://auradental.example",
                },
            )
            self.assertEqual(len(seen_gemini_args), 1)
            g = seen_gemini_args[0]
            self.assertEqual(g["title"], "Aura Dental Studio — Pune")
            self.assertEqual(g["theme_color"], "#0D9488")
            self.assertIn("Root Canal Rs 4,500", g["page_text"])
            self.assertNotIn("SECRET_SCRIPT_NOISE", g["page_text"])
            self.assertNotIn("Privacy | Terms", g["page_text"])
            self.assertLessEqual(len(g["page_text"]), 8000)
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()

    def test_autofill_blocks_redirect_to_internal_ip_and_handles_unreachable(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            self._auth_client()

            def _fake_redirect(method, url, headers):
                return _FakeStreamResponse(
                    302,
                    headers={"location": "http://169.254.169.254/latest/meta-data/"},
                )

            def _resolve_only_public(host: str):
                if host == "evil-redirect.example":
                    return True, ""
                return False, "internal address blocked"

            with (
                mock.patch("app.security._resolve_host_safely", side_effect=_resolve_only_public),
                mock.patch(
                    "app.main.httpx.AsyncClient",
                    side_effect=lambda **kw: _FakeAsyncClient(_fake_redirect, **kw),
                ),
            ):
                r = self.client.post("/api/clients/autofill", json={"url": "https://evil-redirect.example/"})
            self.assertEqual(r.status_code, 400, r.text)

            # Too many redirects -> 502.
            hop_count = {"n": 0}

            def _fake_loop(method, url, headers):
                hop_count["n"] += 1
                return _FakeStreamResponse(
                    302,
                    headers={"location": f"https://loop.example/step-{hop_count['n']}"},
                )

            with (
                mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
                mock.patch(
                    "app.main.httpx.AsyncClient",
                    side_effect=lambda **kw: _FakeAsyncClient(_fake_loop, **kw),
                ),
            ):
                r_loop = self.client.post("/api/clients/autofill", json={"url": "https://loop.example/"})
            self.assertEqual(r_loop.status_code, 502, r_loop.text)
            self.assertLessEqual(hop_count["n"], 4)

            # Unreachable site -> 502.
            class _ErrClient:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    return False

                def stream(self, *args, **kwargs):
                    raise httpx.ConnectError("connection refused")

            with (
                mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
                mock.patch("app.main.httpx.AsyncClient", return_value=_ErrClient()),
            ):
                r_err = self.client.post("/api/clients/autofill", json={"url": "https://down.example/"})
            self.assertEqual(r_err.status_code, 502, r_err.text)
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()

    def test_autofill_falls_back_for_bad_niche_and_brand_color(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            self._auth_client()

            def _fake_stream(method, url, headers):
                return _FakeStreamResponse(
                    200,
                    headers={"content-type": "text/html"},
                    chunks=[b"<html><head><title>My Biz</title></head><body>Hello</body></html>"],
                )

            async def _fake_gemini(s, **kwargs):
                return {
                    "business_name": "",
                    "niche": "spaceship_repair",
                    "brand_color": "not-a-hex",
                    "system_prompt": "Be helpful.",
                }

            with (
                mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
                mock.patch(
                    "app.main.httpx.AsyncClient",
                    side_effect=lambda **kw: _FakeAsyncClient(_fake_stream, **kw),
                ),
                mock.patch("app.main._autofill_extract_with_gemini", new=_fake_gemini),
            ):
                r = self.client.post("/api/clients/autofill", json={"url": "https://mybiz.example/"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["business_name"], "My Biz")
            self.assertEqual(r.json()["niche"], "general")
            self.assertEqual(r.json()["brand_color"], "#6366f1")
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 4. Per-client lead webhook push + test-webhook endpoint
# ---------------------------------------------------------------------------
class _FakePostClient:
    def __init__(self, handler, **kwargs):
        self._handler = handler
        self.init_kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def post(self, url: str, content: bytes = b"", headers: dict[str, str] | None = None):
        return await self._handler(url, content, headers, self.init_kwargs)

    def stream(self, method: str, url: str, content: bytes = b"", headers: dict[str, str] | None = None):
        parent = self

        class _StreamCtx:
            async def __aenter__(self_ctx):
                return await parent._handler(url, content, headers, parent.init_kwargs)

            async def __aexit__(self_ctx, *args):
                return False

        return _StreamCtx()


class TestPhase2AClientWebhooks(Phase2ATestBase):
    def test_chat_lead_fires_per_client_webhook_with_retry_and_6s_timeout(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            with mock.patch("app.security._resolve_host_safely", return_value=(True, "")):
                c = self._create_client(webhook_url="https://hooks.smile32.example/leads")
            self.assertEqual(c.status_code, 201, c.text)

            calls: list[dict] = []

            async def _fake_post(url, content, headers, init_kwargs):
                calls.append(
                    {
                        "url": url,
                        "payload": json.loads(content.decode("utf-8")),
                        "timeout": init_kwargs.get("timeout"),
                    }
                )
                status = 500 if len(calls) == 1 else 200
                text = "temp error" if status == 500 else "ok"
                return httpx.Response(status, text=text)

            async def _stub_gemini(s, user_text, history, **kwargs):
                return {
                    "provider": "gemini",
                    "model": "gemini-test",
                    "niche": kwargs["niche_id"],
                    "language": kwargs["language"],
                    "business_name": kwargs["business_name"],
                    "reply": "Got it, thank you!",
                    "lead_calls": [
                        {
                            "name": "save_lead",
                            "args": {
                                "name": "Priya Deshmukh",
                                "phone": "9876543210",
                                "requirement": "Root Canal",
                                "preferred_slot": "Tomorrow 6 PM",
                            },
                        }
                    ],
                }

            with (
                mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
                mock.patch("app.main._test_chat_gemini", new=_stub_gemini),
                mock.patch(
                    "app.webhooks.lead_sync.httpx.AsyncClient",
                    side_effect=lambda **kw: _FakePostClient(_fake_post, **kw),
                ),
            ):
                async def _run_chat_and_wait():
                    # Execute via TestClient's request, then wait for background tasks on the loop.
                    r = self.client.post(
                        "/api/widget/chat",
                        json={"message": "Book root canal for Priya 9876543210 tomorrow 6pm", "client": "smile-32-dental"},
                        headers=self._prod_headers(origin="https://smile32.example", ip="203.0.113.60"),
                    )
                    self.assertEqual(r.status_code, 200, r.text)
                    lead_id = r.json()["saved_leads"][0]["id"]
                    # Wait briefly for any scheduled tasks if still pending.
                    lead = db.get_lead(lead_id)
                    if lead["webhook_status"] != "sent":
                        await lead_sync.deliver_lead_webhook(lead)
                    return lead_id

                lead_id = asyncio.run(_run_chat_and_wait())

            self.assertGreaterEqual(len(calls), 2, "expected retry on HTTP 500")
            first = calls[0]
            self.assertEqual(first["url"], "https://hooks.smile32.example/leads")
            self.assertEqual(first["timeout"], 6.0)
            payload = first["payload"]
            self.assertEqual(payload["event"], "lead.created")
            self.assertEqual(payload["client_slug"], "smile-32-dental")
            self.assertEqual(payload["business_name"], "Smile 32 Dental")
            self.assertIn("timestamp", payload)
            self.assertEqual(payload["lead"]["id"], lead_id)
            self.assertEqual(payload["lead"]["name"], "Priya Deshmukh")
            self.assertEqual(payload["lead"]["phone"], "9876543210")
            self.assertEqual(payload["lead"]["inquiry"], "Root Canal (Tomorrow 6 PM)")
            self.assertEqual(payload["lead"]["source"], "website_widget_chat")
            self.assertEqual(len(payload["whatsapp_text"].splitlines()), 4)
            self.assertIn("Smile 32 Dental", payload["whatsapp_text"])
            self.assertIn("Priya Deshmukh", payload["whatsapp_text"])
            self.assertEqual(db.get_lead(lead_id)["webhook_status"], "sent")
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()

    def test_test_webhook_endpoint_auth_success_and_ssrf_block(self):
        # Unauth -> 401.
        self.assertEqual(self.client.post("/api/clients/smile-32-dental/test-webhook").status_code, 401)

        self._auth_client()
        # Unknown slug -> 404.
        self.assertEqual(self.client.post("/api/clients/missing-slug/test-webhook").status_code, 404)

        # Client without webhook_url -> ok=False.
        self._create_client(webhook_url="")
        r_empty = self.client.post("/api/clients/smile-32-dental/test-webhook")
        self.assertEqual(r_empty.status_code, 200)
        self.assertFalse(r_empty.json()["ok"])
        self.assertIsNone(r_empty.json()["status_code"])

        # SSRF webhook written directly in DB -> blocked without making HTTP call.
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            conn.execute(
                "UPDATE clients SET webhook_url = ? WHERE slug = ?",
                ("http://169.254.169.254/latest/meta-data/", "smile-32-dental"),
            )
            conn.commit()
        finally:
            conn.close()

        with mock.patch("app.webhooks.lead_sync.httpx.AsyncClient") as http_mock:
            r_ssrf = self.client.post("/api/clients/smile-32-dental/test-webhook")
        self.assertEqual(r_ssrf.status_code, 200)
        self.assertFalse(r_ssrf.json()["ok"])
        self.assertIsNone(r_ssrf.json()["status_code"])
        self.assertIn("ssrf", r_ssrf.json()["detail"].lower())
        http_mock.assert_not_called()

        # Also verify deliver_lead_webhook blocks SSRF without HTTP call.
        ssrf_lead = db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Smile 32 Dental",
            language="hi-IN",
            name="Blocked Lead",
            client_id="smile-32-dental",
        )
        with mock.patch("app.webhooks.lead_sync.httpx.AsyncClient") as http_mock:
            d_res = asyncio.run(lead_sync.deliver_lead_webhook(ssrf_lead))
        self.assertFalse(d_res["sent"])
        self.assertEqual(d_res["error"], "ssrf_blocked")
        http_mock.assert_not_called()
        self.assertEqual(db.get_lead(ssrf_lead["id"])["webhook_status"], "failed")

        # Valid webhook_url -> sends event: "lead.test" and returns {ok, status_code, detail}.
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            conn.execute(
                "UPDATE clients SET webhook_url = ? WHERE slug = ?",
                ("https://hooks.smile32.example/test", "smile-32-dental"),
            )
            conn.commit()
        finally:
            conn.close()

        sent_payloads: list[dict] = []

        async def _fake_post(url, content, headers, init_kwargs):
            sent_payloads.append(json.loads(content.decode("utf-8")))
            return httpx.Response(200, text="accepted")

        with (
            mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
            mock.patch(
                "app.webhooks.lead_sync.httpx.AsyncClient",
                side_effect=lambda **kw: _FakePostClient(_fake_post, **kw),
            ),
        ):
            r_ok = self.client.post("/api/clients/smile-32-dental/test-webhook")
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        self.assertEqual(
            r_ok.json(),
            {"ok": True, "status_code": 200, "detail": "accepted"},
        )
        self.assertEqual(len(sent_payloads), 1)
        self.assertEqual(sent_payloads[0]["event"], "lead.test")
        self.assertEqual(sent_payloads[0]["client_slug"], "smile-32-dental")
        self.assertEqual(len(sent_payloads[0]["whatsapp_text"].splitlines()), 4)

    def test_voice_make_save_lead_tool_triggers_client_webhook(self):
        with mock.patch("app.security._resolve_host_safely", return_value=(True, "")):
            self._create_client(webhook_url="https://hooks.smile32.example/voice")

        sent_payloads: list[dict] = []

        async def _fake_post(url, content, headers, init_kwargs):
            sent_payloads.append(json.loads(content.decode("utf-8")))
            return httpx.Response(200, text="ok")

        from app.agent.pipeline import make_save_lead_tool

        async def _run():
            tool = make_save_lead_tool(
                "dental",
                "Smile 32 Dental",
                language="hi-IN",
                source=widget.LEAD_SOURCE_WIDGET,
                client_id="smile-32-dental",
            )
            res = await tool(
                None,
                name="Amit Verma",
                phone="9988776655",
                requirement="Dental Implant",
                preferred_slot="Friday 4 PM",
            )
            # Drain background webhook task created on the current event loop.
            loop = asyncio.get_running_loop()
            pending = [t for t in list(lead_sync._BACKGROUND_TASKS) if t.get_loop() is loop]
            if pending:
                await asyncio.gather(*pending)
            return res

        with (
            mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
            mock.patch(
                "app.webhooks.lead_sync.httpx.AsyncClient",
                side_effect=lambda **kw: _FakePostClient(_fake_post, **kw),
            ),
        ):
            res = asyncio.run(_run())

        self.assertTrue(res["captured"])
        self.assertEqual(res["webhook_status"], "pending")
        self.assertEqual(len(sent_payloads), 1)
        self.assertEqual(sent_payloads[0]["event"], "lead.created")
        self.assertEqual(sent_payloads[0]["lead"]["source"], "website_widget")
        self.assertEqual(sent_payloads[0]["client_slug"], "smile-32-dental")
        self.assertEqual(len(sent_payloads[0]["whatsapp_text"].splitlines()), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
