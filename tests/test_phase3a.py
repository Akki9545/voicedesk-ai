"""Phase 3A tests: Migrations, AI Lead Scoring & Summary, Quick Chips, and Isolated Client Portal.

Run with:
    venv\\Scripts\\python -m unittest tests.test_phase3a -v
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
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

_TMP_DIR = tempfile.mkdtemp(prefix="voicedesk_phase3a_")
_TMP_DB = str(Path(_TMP_DIR) / "phase3a.db")

_ENV_OVERRIDES = {
    "DB_PATH": _TMP_DB,
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "phase3a-test-password",
    "SARVAM_INBOUND_SECRET": "inbound-phase3a-s3cret",
    "SESSION_SECRET": "phase3atestsess0123456789abcdef01",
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
from app import db, lead_scoring, security, widget  # noqa: E402
from app.main import app  # noqa: E402
from app.webhooks import lead_sync  # noqa: E402


def _reset_state() -> None:
    security._reset_for_widget_tests()
    security._failed_logins.clear()
    security._rate_buckets.clear()
    db.invalidate_client_origins_cache()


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


class Phase3ATestBase(unittest.TestCase):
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

    def _prod_headers(self, *, origin: str | None = None, ip: str = "198.51.100.77") -> dict[str, str]:
        h = {
            "Host": "voicedesk.example.com",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": ip,
        }
        if origin is not None:
            h["Origin"] = origin
        return h

    def _auth_admin(self) -> None:
        self.client.cookies.clear()
        r = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "phase3a-test-password", "remember": False},
        )
        assert r.status_code == 200, f"admin login failed: {r.status_code} {r.text}"

    def _create_client(self, **overrides):
        self._auth_admin()
        payload = {
            "business_name": "Smile 32 Dental",
            "slug": "smile-32",
            "niche": "dental",
            "allowed_origins": "https://smile32.example",
            "brand_color": "#0d9488",
            "default_language": "hi-IN",
            "max_seconds": 60,
            "mode": "both",
            "system_prompt": "SECRET_PROMPT_DO_NOT_LEAK",
            "notify_phone": "9876543210",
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
# 1. Idempotent SQLite Migrations (Zero Data Loss)
# ---------------------------------------------------------------------------
class TestPhase3AMigrations(unittest.TestCase):
    def test_idempotent_migration_adds_all_phase3a_columns_without_data_loss(self):
        with tempfile.TemporaryDirectory(prefix="vd_p3a_mig_") as tmp:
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
                CREATE TABLE leads (
                    id                TEXT PRIMARY KEY,
                    call_id           TEXT,
                    niche             TEXT NOT NULL,
                    business_name     TEXT NOT NULL,
                    language          TEXT NOT NULL,
                    name              TEXT NOT NULL DEFAULT '',
                    phone             TEXT NOT NULL DEFAULT '',
                    requirement       TEXT NOT NULL DEFAULT '',
                    preferred_slot    TEXT NOT NULL DEFAULT '',
                    lead_status       TEXT NOT NULL DEFAULT 'new',
                    webhook_status    TEXT NOT NULL DEFAULT 'not_configured',
                    webhook_http_code INTEGER,
                    webhook_response  TEXT,
                    created_at        TEXT NOT NULL
                );
                INSERT INTO clients (
                    slug, business_name, niche, allowed_origins, system_prompt,
                    brand_color, default_language, max_seconds, mode,
                    webhook_url, is_active, created_at, updated_at
                ) VALUES (
                    'legacy-dental', 'Legacy Dental', 'dental', 'https://legacy.example', 'Prompt',
                    '#0d9488', 'hi-IN', 60, 'both', '', 1,
                    '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'
                );
                INSERT INTO leads (
                    id, call_id, niche, business_name, language, name, phone,
                    requirement, preferred_slot, lead_status, webhook_status, created_at
                ) VALUES (
                    'lead-converted', NULL, 'dental', 'Legacy Dental', 'hi-IN',
                    'Anita Rao', '9876500000', 'Implant', 'Tomorrow',
                    'converted', 'not_configured', '2026-01-01T00:00:00+00:00'
                );
                """
            )
            conn.commit()
            conn.close()

            # Run twice to prove full idempotency.
            db.init_db(db_path=legacy_db)
            db.init_db(db_path=legacy_db)

            conn = sqlite3.connect(str(legacy_db))
            try:
                client_cols = {r[1] for r in conn.execute("PRAGMA table_info(clients)").fetchall()}
                for col in ("quick_chips", "portal_enabled", "portal_pin_hash"):
                    self.assertIn(col, client_cols)

                lead_cols = {r[1] for r in conn.execute("PRAGMA table_info(leads)").fetchall()}
                for col in ("status", "score", "summary", "notes", "transcript"):
                    self.assertIn(col, lead_cols)

                c_row = conn.execute(
                    "SELECT business_name, quick_chips, portal_enabled, portal_pin_hash "
                    "FROM clients WHERE slug = 'legacy-dental'"
                ).fetchone()
                self.assertEqual(c_row, ("Legacy Dental", "", 1, ""))

                l_row = conn.execute(
                    "SELECT name, status, score, summary, notes, transcript "
                    "FROM leads WHERE id = 'lead-converted'"
                ).fetchone()
                self.assertEqual(l_row, ("Anita Rao", "booked", "warm", "", "", ""))

                # User edit to status must not be clobbered by subsequent init_db().
                conn.execute("UPDATE leads SET status = 'closed' WHERE id = 'lead-converted'")
                conn.commit()
            finally:
                conn.close()

            db.init_db(db_path=legacy_db)
            conn = sqlite3.connect(str(legacy_db))
            try:
                st = conn.execute("SELECT status FROM leads WHERE id = 'lead-converted'").fetchone()[0]
                self.assertEqual(st, "closed")
            finally:
                conn.close()


# ---------------------------------------------------------------------------
# 2. Automatic AI Lead Scoring, Summary, Webhook Payload & Admin PATCH
# ---------------------------------------------------------------------------
class TestPhase3ALeadScoringAndWebhooks(Phase3ATestBase):
    def test_deterministic_fallback_scores_all_tiers(self):
        hot = lead_scoring.score_lead_fallback(
            name="Rohan",
            phone="9876543210",
            requirement="Root Canal",
            preferred_slot="Tomorrow 5 PM",
            niche="dental",
        )
        self.assertEqual(hot["score"], "hot")
        self.assertIn("Root Canal", hot["summary"])

        warm = lead_scoring.score_lead_fallback(
            name="Sneha",
            phone="",
            requirement="Scaling pricing and clinic timings",
            preferred_slot="",
            niche="dental",
        )
        self.assertEqual(warm["score"], "warm")
        self.assertTrue(len(warm["summary"]) > 0)

        cold = lead_scoring.score_lead_fallback(
            name="Visitor",
            phone="",
            requirement="",
            notes="just browsing maybe later",
            niche="general",
        )
        self.assertEqual(cold["score"], "cold")

        spam = lead_scoring.score_lead_fallback(
            name="Promo Bot",
            phone="",
            requirement="Buy backlinks and cheap SEO services https://spam1.example https://spam2.example",
            niche="general",
        )
        self.assertEqual(spam["score"], "spam")

    def test_gemini_scoring_mocked_and_timeout_fallback(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            async def _fake_scorer(*args, **kwargs):
                return {
                    "score": "HOT",
                    "summary": "Patient wants dental implant consultation.\nPrefers Saturday morning slot.",
                }

            with mock.patch("app.lead_scoring._call_gemini_scorer", new=_fake_scorer):
                res = asyncio.run(
                    lead_scoring.score_lead(
                        name="Kiran",
                        phone="9876543210",
                        requirement="Dental Implant",
                        preferred_slot="Saturday morning",
                        niche="dental",
                    )
                )
            self.assertEqual(res["score"], "hot")
            self.assertEqual(len(res["summary"].splitlines()), 2)

            # Timeout -> fallback cleanly without raising.
            async def _slow_scorer(*args, **kwargs):
                await asyncio.sleep(0.5)
                return {"score": "spam", "summary": "Should time out"}

            with mock.patch("app.lead_scoring._call_gemini_scorer", new=_slow_scorer):
                res_to = asyncio.run(
                    lead_scoring.score_lead(
                        name="Kiran",
                        phone="9876543210",
                        requirement="Root Canal booking",
                        preferred_slot="Tomorrow 4 PM",
                        niche="dental",
                        timeout_sec=0.05,
                    )
                )
            self.assertEqual(res_to["score"], "hot")
            self.assertIn("Root Canal", res_to["summary"])

            # Exception -> fallback cleanly without raising.
            async def _boom_scorer(*args, **kwargs):
                raise RuntimeError("Gemini 503")

            with mock.patch("app.lead_scoring._call_gemini_scorer", new=_boom_scorer):
                res_err = asyncio.run(
                    lead_scoring.score_lead(
                        name="Meera",
                        phone="",
                        requirement="Clinic timings?",
                        niche="dental",
                    )
                )
            self.assertEqual(res_err["score"], "warm")
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()

    def test_chat_and_voice_leads_score_and_include_badge_and_summary_in_webhook(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            with mock.patch("app.security._resolve_host_safely", return_value=(True, "")):
                c = self._create_client(webhook_url="https://hooks.smile32.example/leads")
            self.assertEqual(c.status_code, 201, c.text)

            sent_payloads: list[dict] = []

            async def _fake_post(url, content, headers, init_kwargs):
                sent_payloads.append(json.loads(content.decode("utf-8")))
                return httpx.Response(200, text="ok")

            async def _stub_chat(s, user_text, history, **kwargs):
                return {
                    "provider": "gemini",
                    "model": "gemini-test",
                    "niche": kwargs["niche_id"],
                    "language": kwargs["language"],
                    "business_name": kwargs["business_name"],
                    "reply": "Sure, booked for tomorrow!",
                    "lead_calls": [
                        {
                            "name": "save_lead",
                            "args": {
                                "name": "Priya",
                                "phone": "9876543210",
                                "requirement": "Braces Consultation",
                                "preferred_slot": "Tomorrow 5 PM",
                            },
                        }
                    ],
                }

            async def _fake_scorer(*args, **kwargs):
                return {
                    "score": "hot",
                    "summary": "Priya ko braces consultation kal 5 PM chahiye.",
                }

            with (
                mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
                mock.patch("app.main._test_chat_gemini", new=_stub_chat),
                mock.patch("app.lead_scoring._call_gemini_scorer", new=_fake_scorer),
                mock.patch(
                    "app.webhooks.lead_sync.httpx.AsyncClient",
                    side_effect=lambda **kw: _FakePostClient(_fake_post, **kw),
                ),
            ):
                r = self.client.post(
                    "/api/widget/chat",
                    json={"message": "Braces consult tomorrow 5 PM", "client": "smile-32"},
                    headers=self._prod_headers(origin="https://smile32.example"),
                )
                self.assertEqual(r.status_code, 200, r.text)
                lead_id = r.json()["saved_leads"][0]["id"]
                self.assertEqual(r.json()["saved_leads"][0]["score"], "hot")
                self.assertEqual(
                    r.json()["saved_leads"][0]["summary"],
                    "Priya ko braces consultation kal 5 PM chahiye.",
                )

                lead_row = db.get_lead(lead_id)
                self.assertEqual(lead_row["score"], "hot")
                self.assertIn("Braces consult tomorrow 5 PM", lead_row["transcript"])
                if lead_row["webhook_status"] != "sent":
                    asyncio.run(lead_sync.deliver_lead_webhook(lead_row))

            self.assertGreaterEqual(len(sent_payloads), 1)
            payload = sent_payloads[0]
            self.assertEqual(payload["lead"]["score"], "hot")
            self.assertEqual(
                payload["lead"]["summary"],
                "Priya ko braces consultation kal 5 PM chahiye.",
            )
            self.assertIn("[HOT]", payload["whatsapp_text"])
            self.assertIn("Priya ko braces consultation kal 5 PM chahiye.", payload["whatsapp_text"])
            self.assertEqual(len(payload["whatsapp_text"].splitlines()), 4)

            # Verify Voice pipeline save_lead tool also scores and sends [COLD] / [WARM] badge.
            from app.agent.pipeline import make_save_lead_tool

            async def _run_voice():
                tool = make_save_lead_tool(
                    "dental",
                    "Smile 32 Dental",
                    language="hi-IN",
                    source=widget.LEAD_SOURCE_WIDGET,
                    client_id="smile-32",
                )
                res = await tool(None, name="Vikram", requirement="Just checking options")
                loop = asyncio.get_running_loop()
                pending = [t for t in list(lead_sync._BACKGROUND_TASKS) if t.get_loop() is loop]
                if pending:
                    await asyncio.gather(*pending)
                return res

            async def _fake_cold_scorer(*args, **kwargs):
                return {"score": "cold", "summary": "Vikram sirf options dekh rahe hain."}

            with (
                mock.patch("app.security._resolve_host_safely", return_value=(True, "")),
                mock.patch("app.lead_scoring._call_gemini_scorer", new=_fake_cold_scorer),
                mock.patch(
                    "app.webhooks.lead_sync.httpx.AsyncClient",
                    side_effect=lambda **kw: _FakePostClient(_fake_post, **kw),
                ),
            ):
                voice_res = asyncio.run(_run_voice())

            v_lead = db.get_lead(voice_res["lead_id"])
            self.assertEqual(v_lead["score"], "cold")
            self.assertEqual(sent_payloads[-1]["lead"]["score"], "cold")
            self.assertIn("[COLD]", sent_payloads[-1]["whatsapp_text"])
            self.assertIn("Vikram sirf options dekh rahe hain.", sent_payloads[-1]["whatsapp_text"])
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()

    def test_admin_patch_lead_updates_status_score_notes_and_backwards_compat(self):
        self._auth_admin()
        lead = db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Smile 32 Dental",
            language="hi-IN",
            name="Asha",
            phone="9876543210",
        )
        # Unauth rejected.
        self.client.cookies.clear()
        self.assertEqual(
            self.client.patch(f"/api/leads/{lead['id']}", json={"status": "booked"}).status_code,
            401,
        )

        # Admin updates status, score, notes.
        self._auth_admin()
        r = self.client.patch(
            f"/api/leads/{lead['id']}",
            json={"status": "booked", "score": "hot", "notes": "Confirmed Friday 4 PM"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["status"], "booked")
        self.assertEqual(body["score"], "hot")
        self.assertEqual(body["notes"], "Confirmed Friday 4 PM")

        # Backwards compatible lead_status update still works.
        r_legacy = self.client.patch(
            f"/api/leads/{lead['id']}",
            json={"lead_status": "converted"},
        )
        self.assertEqual(r_legacy.status_code, 200, r_legacy.text)
        self.assertEqual(r_legacy.json()["lead_status"], "converted")

        # Invalid enum values rejected with 422.
        self.assertEqual(
            self.client.patch(f"/api/leads/{lead['id']}", json={"status": "bogus"}).status_code,
            422,
        )
        self.assertEqual(
            self.client.patch(f"/api/leads/{lead['id']}", json={"score": "urgent"}).status_code,
            422,
        )


# ---------------------------------------------------------------------------
# 3. Widget Quick-Reply Chips & /widget.js Syntax Check
# ---------------------------------------------------------------------------
class TestPhase3AQuickChips(Phase3ATestBase):
    def test_default_and_custom_quick_chips_in_widget_frame_and_config(self):
        # Legacy dental default chips in /widget-frame and /api/widget/config.
        dental_frame = self.client.get("/widget-frame?niche=dental", headers=self._prod_headers())
        self.assertEqual(dental_frame.status_code, 200)
        for chip in ("Book Appointment", "Check Pricing", "Clinic Timings"):
            self.assertIn(chip, dental_frame.text)
        self.assertNotIn("__WIDGET_QUICK_CHIPS__", dental_frame.text)
        self.assertNotIn("__WIDGET_QUICK_CHIPS_HTML__", dental_frame.text)
        m = re.search(r"<script>([\s\S]*?)</script>", dental_frame.text)
        self.assertIsNotNone(m)
        self._assert_valid_js(m.group(1).encode("utf-8"))

        # Legacy general defaults.
        gen_cfg = self.client.get("/api/widget/config").json()
        self.assertEqual(
            gen_cfg["quick_chips"],
            ["Book a Consultation", "Pricing & Plans", "Working Hours"],
        )

        # Custom client quick_chips (max 3, trimmed, XSS-escaped).
        self._create_client(
            slug="custom-chips",
            business_name="Custom Chips Clinic",
            niche="general",
            quick_chips="Root Canal, Free <script>alert(1)</script> Check, Location, Ignored Fourth",
        )
        c_cfg = self.client.get("/api/widget/config?client=custom-chips").json()
        self.assertEqual(len(c_cfg["quick_chips"]), 3)
        self.assertEqual(c_cfg["quick_chips"][0], "Root Canal")
        self.assertEqual(c_cfg["quick_chips"][2], "Location")

        c_frame = self.client.get("/widget-frame?client=custom-chips", headers=self._prod_headers())
        self.assertEqual(c_frame.status_code, 200)
        self.assertIn('id="quickChips"', c_frame.text)
        self.assertNotIn("<script>alert(1)</script>", c_frame.text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", c_frame.text)
        self.assertNotIn("Ignored Fourth", c_frame.text)
        cm = re.search(r"<script>([\s\S]*?)</script>", c_frame.text)
        self.assertIsNotNone(cm)
        self._assert_valid_js(cm.group(1).encode("utf-8"))

        # /widget.js (legacy and client) both pass node --check.
        legacy_js = self.client.get("/widget.js", headers=self._prod_headers())
        self.assertEqual(legacy_js.status_code, 200)
        self._assert_valid_js(legacy_js.content)

        client_js = self.client.get("/widget.js?client=custom-chips", headers=self._prod_headers())
        self.assertEqual(client_js.status_code, 200)
        self.assertIn('"quick_chips"', client_js.text)
        self._assert_valid_js(client_js.content)


# ---------------------------------------------------------------------------
# 4. Strictly Isolated Client Portal Auth, API & IDOR Security
# ---------------------------------------------------------------------------
class TestPhase3AClientPortalSecurity(Phase3ATestBase):
    def _setup_two_clients(self):
        self._create_client(
            slug="client-a",
            business_name="Client A <Clinic>",
            allowed_origins="https://a.example",
            system_prompt="SECRET_PROMPT_A",
            webhook_url="",
            portal_enabled=1,
        )
        self._create_client(
            slug="client-b",
            business_name="Client B Studio",
            allowed_origins="https://b.example",
            system_prompt="SECRET_PROMPT_B",
            webhook_url="",
            portal_enabled=1,
        )
        lead_a1 = db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Client A Clinic",
            language="hi-IN",
            name="Lead A1",
            phone="9876500001",
            score="hot",
            status="new",
            summary="Hot lead for A",
            client_id="client-a",
        )
        lead_a2 = db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Client A Clinic",
            language="hi-IN",
            name="Lead A2",
            phone="9876500002",
            score="warm",
            status="booked",
            summary="Booked lead for A",
            client_id="client-a",
        )
        lead_b1 = db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Client B Studio",
            language="en-IN",
            name="Lead B1",
            phone="9876500099",
            score="hot",
            status="new",
            summary="Private lead for B",
            client_id="client-b",
        )
        return lead_a1, lead_a2, lead_b1

    def test_clients_api_exposes_portal_fields_and_never_pin_hash(self):
        self._create_client(slug="smile-32", quick_chips="Book, Price, Hours", portal_enabled=1)
        listing = self.client.get("/api/clients", headers=self._prod_headers()).json()
        self.assertEqual(len(listing), 1)
        c = listing[0]
        self.assertEqual(c["quick_chips"], "Book,Price,Hours")
        self.assertEqual(c["portal_enabled"], 1)
        self.assertFalse(c["has_portal_pin"])
        self.assertEqual(c["portal_url"], "https://voicedesk.example.com/portal/smile-32")
        self.assertNotIn("portal_pin_hash", c)

        # Generate random 6-digit PIN (admin only).
        self.client.cookies.clear()
        self.assertEqual(
            self.client.post("/api/clients/smile-32/portal-pin").status_code,
            401,
        )

        self._auth_admin()
        r_bad = self.client.post("/api/clients/smile-32/portal-pin", json={"pin": "12ab"})
        self.assertEqual(r_bad.status_code, 400)

        r_pin = self.client.post("/api/clients/smile-32/portal-pin", headers=self._prod_headers())
        self.assertEqual(r_pin.status_code, 200, r_pin.text)
        pin = r_pin.json()["pin"]
        self.assertRegex(pin, r"^\d{6}$")
        self.assertEqual(r_pin.json()["portal_url"], "https://voicedesk.example.com/portal/smile-32")

        # DB stores salted hash, NOT plaintext PIN.
        stored_hash = db.get_client_portal_pin_hash("smile-32")
        self.assertTrue(stored_hash.startswith("pbkdf2_sha256$"))
        self.assertNotIn(pin, stored_hash)

        # /api/clients reports has_portal_pin=True and NEVER leaks portal_pin_hash.
        after = self.client.get("/api/clients/smile-32", headers=self._prod_headers()).json()
        self.assertTrue(after["has_portal_pin"])
        self.assertNotIn("portal_pin_hash", after)

    def test_portal_login_cookie_isolation_idor_and_rate_limit(self):
        lead_a1, lead_a2, lead_b1 = self._setup_two_clients()

        # Set explicit 6-digit PINs for A and B.
        pin_a = self.client.post(
            "/api/clients/client-a/portal-pin",
            json={"pin": "112233"},
            headers=self._prod_headers(),
        )
        self.assertEqual(pin_a.status_code, 200, pin_a.text)
        pin_b = self.client.post(
            "/api/clients/client-b/portal-pin",
            json={"pin": "445566"},
            headers=self._prod_headers(),
        )
        self.assertEqual(pin_b.status_code, 200, pin_b.text)

        # Public GET /portal/{slug} works without admin auth and escapes XSS.
        self.client.cookies.clear()
        page_a = self.client.get("/portal/client-a", follow_redirects=False)
        self.assertEqual(page_a.status_code, 200, page_a.text)
        self.assertIn("Client A &lt;Clinic&gt;", page_a.text)
        self.assertNotIn("SECRET_PROMPT_A", page_a.text)
        pm = re.search(r"<script>([\s\S]*?)</script>", page_a.text)
        self.assertIsNotNone(pm)
        self._assert_valid_js(pm.group(1).encode("utf-8"))

        # Missing portal -> 404.
        self.assertEqual(self.client.get("/portal/nonexistent").status_code, 404)

        # Admin cookie ALONE cannot access portal /overview (strictly isolated).
        self._auth_admin()
        self.assertEqual(self.client.get("/api/portal/client-a/overview").status_code, 401)
        self.client.cookies.clear()

        # Wrong PIN -> 401.
        r_wrong = self.client.post(
            "/api/portal/client-a/login",
            json={"pin": "999999"},
            headers=self._prod_headers(ip="203.0.113.200"),
        )
        self.assertEqual(r_wrong.status_code, 401)

        # Valid PIN for Client A over HTTPS -> sets isolated vd_portal_session cookie.
        with TestClient(app, base_url="https://voicedesk.example.com") as https_client:
            r_ok = https_client.post(
                "/api/portal/client-a/login",
                json={"pin": "112233"},
                headers=self._prod_headers(ip="203.0.113.200"),
            )
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            set_cookie = r_ok.headers.get("set-cookie", "")
            self.assertIn("vd_portal_session=", set_cookie)
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=lax", set_cookie)
            self.assertIn("Secure", set_cookie)
            self.assertIn("Max-Age=604800", set_cookie)
            self.assertNotIn("voicedesk_session", https_client.cookies)

            # Client A overview returns ONLY safe fields, KPIs, and own leads.
            ov_a = https_client.get("/api/portal/client-a/overview", headers=self._prod_headers())
            self.assertEqual(ov_a.status_code, 200, ov_a.text)
            data = ov_a.json()
            self.assertEqual(data["client"]["slug"], "client-a")
            self.assertNotIn("system_prompt", data["client"])
            self.assertNotIn("webhook_url", data["client"])
            self.assertNotIn("portal_pin_hash", data["client"])
            self.assertNotIn("notify_phone", data["client"])
            self.assertEqual(data["kpis"], {"total": 2, "hot": 1, "new": 1, "booked": 1})
            self.assertEqual({l["name"] for l in data["leads"]}, {"Lead A1", "Lead A2"})

            # Client A can update ONLY status and notes on own lead (score tampering ignored).
            pa = https_client.patch(
                f"/api/portal/client-a/leads/{lead_a1['id']}",
                json={"status": "booked", "notes": "Called and booked", "score": "spam"},
                headers=self._prod_headers(),
            )
            self.assertEqual(pa.status_code, 200, pa.text)
            self.assertEqual(pa.json()["status"], "booked")
            self.assertEqual(pa.json()["notes"], "Called and booked")
            self.assertEqual(pa.json()["score"], "hot")  # unchanged!

            # --- Cross-client IDOR checks ---
            # Client A cookie on Client B's /overview -> 403.
            self.assertEqual(
                https_client.get("/api/portal/client-b/overview", headers=self._prod_headers()).status_code,
                403,
            )
            # Client A cookie on Client B's PATCH /api/portal/client-b/leads/{b_lead} -> 403.
            self.assertEqual(
                https_client.patch(
                    f"/api/portal/client-b/leads/{lead_b1['id']}",
                    json={"status": "closed"},
                    headers=self._prod_headers(),
                ).status_code,
                403,
            )
            # Client A cookie trying to mutate Client B's lead via Client A's URL -> 404.
            self.assertEqual(
                https_client.patch(
                    f"/api/portal/client-a/leads/{lead_b1['id']}",
                    json={"status": "closed"},
                    headers=self._prod_headers(),
                ).status_code,
                404,
            )
            self.assertEqual(db.get_lead(lead_b1["id"])["status"], "new")

            # Client A portal cookie CANNOT access Admin APIs -> 401.
            self.assertEqual(https_client.get("/api/clients", headers=self._prod_headers()).status_code, 401)
            self.assertEqual(
                https_client.patch(
                    f"/api/leads/{lead_a1['id']}",
                    json={"score": "cold"},
                    headers=self._prod_headers(),
                ).status_code,
                401,
            )

            # Logout clears vd_portal_session.
            r_out = https_client.post("/api/portal/client-a/logout", headers=self._prod_headers())
            self.assertEqual(r_out.status_code, 200)
            self.assertEqual(
                https_client.get("/api/portal/client-a/overview", headers=self._prod_headers()).status_code,
                401,
            )

            # Tampered / expired portal cookie -> 401.
            https_client.cookies.set(
                "vd_portal_session",
                "eyJzbHVnIjoiY2xpZW50LWEiLCJleHAiOjk5OTk5OTk5OTl9.badhex",
            )
            self.assertEqual(
                https_client.get("/api/portal/client-a/overview", headers=self._prod_headers()).status_code,
                401,
            )
        expired_cookie = security.create_portal_session_cookie("client-a", ttl_sec=60)
        with mock.patch("app.security.time.time", return_value=time.time() + 120):
            self.assertIsNone(security.verify_portal_session_cookie(expired_cookie))

        # Disable portal_enabled=0 -> /portal/{slug} and /login return 404.
        self._auth_admin()
        self.client.patch("/api/clients/client-a", json={"portal_enabled": 0})
        self.client.cookies.clear()
        self.assertEqual(self.client.get("/portal/client-a").status_code, 404)
        self.assertEqual(
            self.client.post(
                "/api/portal/client-a/login",
                json={"pin": "112233"},
                headers=self._prod_headers(ip="203.0.113.201"),
            ).status_code,
            404,
        )

        # Per-IP rate limit: 10 failed attempts -> 11th returns 429.
        for i in range(10):
            rr = self.client.post(
                "/api/portal/client-b/login",
                json={"pin": f"{i:06d}"},
                headers=self._prod_headers(ip="203.0.113.250"),
            )
            self.assertEqual(rr.status_code, 401, f"attempt {i+1}: {rr.status_code} {rr.text}")
        r_rl = self.client.post(
            "/api/portal/client-b/login",
            json={"pin": "445566"},
            headers=self._prod_headers(ip="203.0.113.250"),
        )
        self.assertEqual(r_rl.status_code, 429, f"11th attempt should be 429, got {r_rl.status_code}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
