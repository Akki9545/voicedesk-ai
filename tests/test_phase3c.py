"""Phase 3C tests: Website Admin SSO Embed + Live Data Auto-Sync.

Covers the SSO integration-key + portal-sso-token flow, the /portal/{slug}
iframe-embedding CSP carve-out, live-data auto-sync (size cap, prompt
injection for voice + chat), and 100% backwards compatibility with the
standalone PIN login + existing admin CSP.

Run with:
    venv\\Scripts\\python -m unittest tests.test_phase3c -v
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sys

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

_TMP_DIR = tempfile.mkdtemp(prefix="voicedesk_phase3c_")
_TMP_DB = str(Path(_TMP_DIR) / "phase3c.db")

_ENV_OVERRIDES = {
    "DB_PATH": _TMP_DB,
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "phase3c-test-password",
    "SARVAM_INBOUND_SECRET": "inbound-phase3c-s3cret",
    "SESSION_SECRET": "phase3ctestsess0123456789abcdef01",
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
from app import db, security  # noqa: E402
from app.agent.prompt import build_system_prompt  # noqa: E402
from app.main import app  # noqa: E402


def _reset_state() -> None:
    security._reset_for_widget_tests()
    security._failed_logins.clear()
    security._rate_buckets.clear()
    db.invalidate_client_origins_cache()


class Phase3CTestBase(unittest.TestCase):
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

    def _prod_headers(self, *, origin: str | None = None) -> dict[str, str]:
        h = {"Host": "voicedesk.example.com", "X-Forwarded-Proto": "https"}
        if origin is not None:
            h["Origin"] = origin
        return h

    def _auth_admin(self) -> None:
        self.client.cookies.clear()
        r = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "phase3c-test-password", "remember": False},
        )
        assert r.status_code == 200, f"admin login failed: {r.status_code} {r.text}"

    def _create_client(self, **overrides):
        self._auth_admin()
        payload = {
            "business_name": "Smile 32 Dental",
            "slug": "smile-32",
            "niche": "dental",
            "allowed_origins": "https://smile32.example",
            "system_prompt": "SECRET_PROMPT_DO_NOT_LEAK",
        }
        payload.update(overrides)
        return self.client.post(
            "/api/clients",
            json=payload,
            headers=self._prod_headers(),
        )

    def _issue_integration_key(self, slug: str) -> str:
        r = self.client.post(f"/api/clients/{slug}/integration-key", headers=self._prod_headers())
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["integration_key"]


# ---------------------------------------------------------------------------
# 1. Idempotent migration + GET /api/clients exposure
# ---------------------------------------------------------------------------
class TestPhase3CMigrations(Phase3CTestBase):
    def test_idempotent_migration_adds_phase3c_columns_without_data_loss(self):
        # Build a *legacy* clients table (pre-Phase 3C) by hand on a throwaway DB.
        legacy_db = Path(tempfile.mkdtemp(prefix="voicedesk_phase3c_legacy_")) / "legacy.db"
        conn = sqlite3.connect(str(legacy_db))
        try:
            conn.execute(
                """
                CREATE TABLE clients (
                    slug TEXT PRIMARY KEY, business_name TEXT NOT NULL,
                    niche TEXT NOT NULL DEFAULT 'dental_clinic',
                    allowed_origins TEXT NOT NULL DEFAULT '',
                    system_prompt TEXT NOT NULL DEFAULT '',
                    brand_color TEXT NOT NULL DEFAULT '#6366f1',
                    default_language TEXT NOT NULL DEFAULT 'hi-IN',
                    max_seconds INTEGER NOT NULL DEFAULT 60,
                    mode TEXT NOT NULL DEFAULT 'both',
                    webhook_url TEXT NOT NULL DEFAULT '',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    monthly_voice_limit_mins INTEGER NOT NULL DEFAULT 150,
                    voice_seconds_used INTEGER NOT NULL DEFAULT 0,
                    usage_month TEXT NOT NULL DEFAULT '',
                    notify_phone TEXT NOT NULL DEFAULT '',
                    quick_chips TEXT NOT NULL DEFAULT '',
                    portal_enabled INTEGER NOT NULL DEFAULT 1,
                    portal_pin_hash TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO clients (slug, business_name, created_at, updated_at) VALUES "
                "('legacy','Legacy Biz','2026-01-01T00:00:00','2026-01-01T00:00:00')"
            )
            conn.commit()
        finally:
            conn.close()

        # Running init_db twice must add the new columns exactly once and preserve data.
        db.init_db(db_path=legacy_db)
        db.init_db(db_path=legacy_db)
        conn = sqlite3.connect(str(legacy_db))
        try:
            cols = [row[1] for row in conn.execute("PRAGMA table_info(clients)").fetchall()]
            for c in ("integration_key_hash", "live_knowledge", "live_knowledge_updated_at"):
                self.assertIn(c, cols, f"missing column {c}")
            # No data loss, and new columns default to empty (never clobber legacy rows).
            row = conn.execute(
                "SELECT business_name, integration_key_hash, live_knowledge, live_knowledge_updated_at "
                "FROM clients WHERE slug='legacy'"
            ).fetchone()
            self.assertEqual(row[0], "Legacy Biz")
            self.assertEqual(row[1], "")
            self.assertEqual(row[2], "")
            self.assertEqual(row[3], "")
        finally:
            conn.close()
        shutil.rmtree(legacy_db.parent, ignore_errors=True)

    def test_clients_api_exposes_has_integration_key_and_sync_time_never_hash(self):
        self._create_client(slug="smile-32", allowed_origins="https://smile32.example")
        self._auth_admin()
        key_resp = self.client.post(
            "/api/clients/smile-32/integration-key", headers=self._prod_headers()
        )
        self.assertEqual(key_resp.status_code, 200)
        key = key_resp.json()["integration_key"]
        # Sync some live data to populate the timestamp using X-VoiceDesk-Key.
        self.assertEqual(
            self.client.post(
                "/api/clients/smile-32/sync-data",
                json={"timings": "Mon-Sat 10am-8pm"},
                headers={**self._prod_headers(), "X-VoiceDesk-Key": key},
            ).status_code,
            200,
        )

        listing = self.client.get("/api/clients", headers=self._prod_headers()).json()
        self.assertEqual(len(listing), 1)
        c = listing[0]
        self.assertTrue(c["has_integration_key"])
        self.assertIn("live_knowledge_updated_at", c)
        self.assertNotIn("integration_key_hash", c)
        self.assertNotIn("live_knowledge", c)


# ---------------------------------------------------------------------------
# 2. Per-client integration key management (admin only, no plaintext in DB)
# ---------------------------------------------------------------------------
class TestPhase3CIntegrationKey(Phase3CTestBase):
    def test_integration_key_requires_admin_and_stores_hash_only(self):
        self._create_client(slug="smile-32")
        self.client.cookies.clear()
        # No admin session -> 401.
        self.assertEqual(
            self.client.post("/api/clients/smile-32/integration-key").status_code, 401
        )

        self._auth_admin()
        r = self.client.post(
            "/api/clients/smile-32/integration-key", headers=self._prod_headers()
        )
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        key = body["integration_key"]
        self.assertRegex(key, r"^vd_live_[0-9a-f]{32}$")
        self.assertIn("env_snippet", body)
        self.assertIn(key, body["env_snippet"])

        # The DB stores ONLY the salted hash, never the plaintext key.
        stored = db.get_client_integration_key_hash("smile-32")
        self.assertTrue(stored.startswith("pbkdf2_sha256$"))
        self.assertNotIn(key, stored)
        self.assertNotIn(key, db.get_client("smile-32")["integration_key_hash"])

        # Constant-time verifier accepts the right key, rejects a wrong one.
        self.assertTrue(security.verify_integration_key_hash(key, stored))
        self.assertFalse(security.verify_integration_key_hash("vd_live_" + "0" * 32, stored))

    def test_rotate_integration_key_invalidates_previous(self):
        self._create_client(slug="smile-32")
        first = self._issue_integration_key("smile-32")
        second = self._issue_integration_key("smile-32")
        self.assertNotEqual(first, second)
        stored = db.get_client_integration_key_hash("smile-32")
        self.assertTrue(security.verify_integration_key_hash(second, stored))
        self.assertFalse(security.verify_integration_key_hash(first, stored))


# ---------------------------------------------------------------------------
# 3. Portal SSO token: minting + bearer access + cross-client isolation
# ---------------------------------------------------------------------------
class TestPhase3CPortalSSO(Phase3CTestBase):
    def _two_clients(self):
        self._create_client(slug="client-a", allowed_origins="https://a.example", portal_enabled=1)
        self._create_client(slug="client-b", allowed_origins="https://b.example", portal_enabled=1)
        lead_a = db.save_lead(
            call_id=None, niche="dental", business_name="A", language="hi-IN",
            name="Lead A", phone="1111", client_id="client-a",
        )
        return lead_a

    def test_valid_key_mints_token_and_bearer_accesses_own_client(self):
        self._two_clients()
        key_a = self._issue_integration_key("client-a")
        r = self.client.post(
            "/api/clients/client-a/portal-sso-token",
            headers={**self._prod_headers(), "X-VoiceDesk-Key": key_a},
        )
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["expires_in"], 3600)
        self.assertIn("/portal/client-a?embed=1#token=", body["embed_url"])
        token = body["token"]

        # Bearer token opens client-a's overview + can PATCH its own lead.
        ov = self.client.get(
            "/api/portal/client-a/overview",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(ov.status_code, 200, ov.text)
        self.assertEqual(ov.json()["client"]["slug"], "client-a")

        lead_a = db.list_leads(client_id="client-a", limit=1)[0]
        patch = self.client.patch(
            f"/api/portal/client-a/leads/{lead_a['id']}",
            json={"status": "booked"},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(patch.status_code, 200, patch.text)
        self.assertEqual(patch.json()["status"], "booked")

    def test_missing_or_wrong_key_rejected(self):
        self._two_clients()
        # No key at all -> 401.
        self.assertEqual(
            self.client.post("/api/clients/client-a/portal-sso-token",
                             headers=self._prod_headers()).status_code,
            401,
        )
        # Client B's key cannot mint for Client A (cross-client -> 401/403).
        key_b = self._issue_integration_key("client-b")
        cross = self.client.post(
            "/api/clients/client-a/portal-sso-token",
            headers={**self._prod_headers(), "X-VoiceDesk-Key": key_b},
        )
        self.assertIn(cross.status_code, (401, 403), cross.text)

    def test_bearer_token_cross_client_is_403(self):
        self._two_clients()
        key_a = self._issue_integration_key("client-a")
        token_a = self.client.post(
            "/api/clients/client-a/portal-sso-token",
            headers={**self._prod_headers(), "X-VoiceDesk-Key": key_a},
        ).json()["token"]

        # A's bearer token cannot open B's overview (403, not 200/401).
        cross = self.client.get(
            "/api/portal/client-b/overview",
            headers={"Authorization": f"Bearer {token_a}"},
        )
        self.assertEqual(cross.status_code, 403, cross.text)

        # Forged / malformed bearer -> 401.
        forged = self.client.get(
            "/api/portal/client-b/overview",
            headers={"Authorization": "Bearer not-a-real-token"},
        )
        self.assertEqual(forged.status_code, 401, forged.text)

    def test_sso_token_rejected_when_portal_disabled(self):
        self._create_client(slug="client-a", portal_enabled=0)
        key_a = self._issue_integration_key("client-a")
        r = self.client.post(
            "/api/clients/client-a/portal-sso-token",
            headers={**self._prod_headers(), "X-VoiceDesk-Key": key_a},
        )
        self.assertEqual(r.status_code, 403, r.text)

    def test_standalone_pin_login_still_works(self):
        """100% backwards compat: the vd_portal_session cookie path is unchanged."""
        self._create_client(slug="client-a", allowed_origins="https://a.example", portal_enabled=1)
        pin = self.client.post(
            "/api/clients/client-a/portal-pin",
            json={"pin": "123456"},
            headers=self._prod_headers(),
        ).json()["pin"]

        # The portal session cookie is Secure, so login over HTTPS (mirrors Phase 3A).
        self.client.cookies.clear()
        with TestClient(app, base_url="https://voicedesk.example.com") as https_client:
            login = https_client.post(
                "/api/portal/client-a/login",
                json={"pin": pin},
                headers=self._prod_headers(),
            )
            self.assertEqual(login.status_code, 200, login.text)
            ov = https_client.get("/api/portal/client-a/overview", headers=self._prod_headers())
            self.assertEqual(ov.status_code, 200, ov.text)
            self.assertEqual(ov.json()["client"]["slug"], "client-a")


# ---------------------------------------------------------------------------
# 4. /portal/{slug} iframe-embed CSP + admin CSP regression
# ---------------------------------------------------------------------------
class TestPhase3CFrameHeaders(Phase3CTestBase):
    def test_portal_sends_frame_ancestors_without_x_frame_options(self):
        self._create_client(slug="smile-32", allowed_origins="https://smile32.example")
        r = self.client.get("/portal/smile-32")
        self.assertEqual(r.status_code, 200, r.text)
        csp = r.headers.get("content-security-policy", "")
        self.assertIn("frame-ancestors 'self' https://smile32.example", csp)
        # The static DENY header must be omitted so the SSO iframe can load.
        self.assertNotIn("x-frame-options", {k.lower() for k in r.headers})

    def test_admin_root_still_sends_x_frame_options_deny(self):
        self._auth_admin()
        r = self.client.get("/")
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers.get("content-security-policy", ""))

    def test_portal_404_keeps_strict_headers(self):
        r = self.client.get("/portal/does-not-exist")
        self.assertEqual(r.status_code, 404)
        # Unknown client -> falls back to the global strict DENY header.
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")


# ---------------------------------------------------------------------------
# 5. Live website data auto-sync: endpoint + prompt injection (voice + chat)
# ---------------------------------------------------------------------------
class TestPhase3CSyncData(Phase3CTestBase):
    def _sync_ok(self, key: str, payload: dict) -> int:
        return self.client.post(
            "/api/clients/smile-32/sync-data",
            json=payload,
            headers={**self._prod_headers(), "X-VoiceDesk-Key": key},
        ).status_code

    def test_sync_updates_live_knowledge_and_preserves_base_prompt(self):
        self._create_client(
            slug="smile-32",
            allowed_origins="https://smile32.example",
            system_prompt="SECRET_PROMPT_DO_NOT_LEAK",
        )
        key = self._issue_integration_key("smile-32")
        before = db.get_client("smile-32")["system_prompt"]
        self.assertEqual(before, "SECRET_PROMPT_DO_NOT_LEAK")

        self.assertEqual(
            self._sync_ok(key, {
                "timings": "Mon-Sat 9am-7pm, Sun closed",
                "pricing": "Cleaning Rs 1500, Whitening Rs 8000",
                "services": [{"name": "Root Canal", "price": "Rs 6000"}],
            }),
            200,
        )
        c = db.get_client("smile-32")
        self.assertTrue(c["live_knowledge"])
        self.assertIn("Timings:", c["live_knowledge"])
        self.assertIn("Root Canal", c["live_knowledge"])
        self.assertTrue(c["live_knowledge_updated_at"])
        # Base system_prompt untouched by the sync.
        self.assertEqual(db.get_client("smile-32")["system_prompt"], "SECRET_PROMPT_DO_NOT_LEAK")

    def test_sync_requires_valid_key_or_admin(self):
        self._create_client(slug="smile-32")
        # No key, no admin -> 401.
        self.client.cookies.clear()
        r = self.client.post(
            "/api/clients/smile-32/sync-data",
            json={"timings": "x"},
            headers=self._prod_headers(),
        )
        self.assertEqual(r.status_code, 401, r.text)
        # Wrong key -> 401.
        r2 = self.client.post(
            "/api/clients/smile-32/sync-data",
            json={"timings": "x"},
            headers={**self._prod_headers(), "X-VoiceDesk-Key": "vd_live_" + "f" * 32},
        )
        self.assertEqual(r2.status_code, 401, r2.text)

    def test_oversized_payload_rejected(self):
        self._create_client(slug="smile-32")
        key = self._issue_integration_key("smile-32")
        big = {"pricing": "x" * (25 * 1024)}  # > 20 KB
        r = self.client.post(
            "/api/clients/smile-32/sync-data",
            json=big,
            headers={**self._prod_headers(), "X-VoiceDesk-Key": key},
        )
        self.assertIn(r.status_code, (413, 422), r.text)

    def test_sync_rejects_flexible_items_list(self):
        self._create_client(slug="smile-32")
        key = self._issue_integration_key("smile-32")
        self.assertEqual(
            self._sync_ok(key, {"items": [{"name": "Festive Offer", "note": "20% off crowns"}]}),
            200,
        )
        self.assertIn("Festive Offer", db.get_client("smile-32")["live_knowledge"])

    def _seed_lead(self, client_slug: str, phone: str) -> str:
        lead = db.save_lead(
            call_id=None, niche="dental", business_name="B", language="hi-IN",
            name="L", phone=phone, client_id=client_slug,
        )
        return lead["id"]

    def test_prompt_builder_includes_live_data_for_voice_and_chat(self):
        self._create_client(
            slug="smile-32", allowed_origins="https://smile32.example", mode="both"
        )
        key = self._issue_integration_key("smile-32")
        self.assertEqual(
            self._sync_ok(key, {"timings": "Now open 24x7", "pricing": "Teeth Rs 1"}), 200
        )
        live = db.get_client("smile-32")["live_knowledge"]
        self.assertTrue(live)

        marker = "LIVE UPDATED BUSINESS DATA"
        # Voice path: build_system_prompt now appends live data (custom + default branches).
        custom_prompt = build_system_prompt(
            niche_id="dental", business_name="Smile 32", language="hi-IN",
            custom_system_prompt="SECRET_PROMPT_DO_NOT_LEAK", live_data=live,
        )
        self.assertIn(marker, custom_prompt)
        self.assertIn(live, custom_prompt)
        # And the base custom prompt is still present (never overwritten).
        self.assertIn("SECRET_PROMPT_DO_NOT_LEAK", custom_prompt)

        default_prompt = build_system_prompt(
            niche_id="dental", business_name="Smile 32", language="en-IN", live_data=live
        )
        self.assertIn(marker, default_prompt)

        # No live data -> marker absent (backwards compatible).
        self.assertNotIn(
            marker,
            build_system_prompt(niche_id="dental", business_name="X", language="en-IN"),
        )

    def test_chat_prompt_injects_live_knowledge(self):
        """The /api/widget/chat handler threads the client's live_knowledge into the prompt."""
        self._create_client(
            slug="smile-32",
            allowed_origins="https://smile32.example",
            mode="both",
            system_prompt="SECRET_PROMPT_DO_NOT_LEAK",
        )
        key = self._issue_integration_key("smile-32")
        self.assertEqual(
            self._sync_ok(key, {"timings": "Now open 24x7", "pricing": "Teeth Rs 1"}), 200
        )
        live = db.get_client("smile-32")["live_knowledge"]
        self.assertTrue(live)

        captured: dict = {}

        async def _fake_chat(s, user_text, history, **kw):
            captured["live_data"] = kw.get("live_data")
            captured["custom_system_prompt"] = kw.get("custom_system_prompt")
            return {"reply": "ok", "lead_calls": []}

        # GEMINI_API_KEY must be configured or the handler short-circuits to 503.
        saved_gemini = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings
        get_settings.cache_clear()
        try:
            with mock.patch("app.main._test_chat_gemini", new=_fake_chat):
                r = self.client.post(
                    "/api/widget/chat",
                    json={"message": "hi", "client": "smile-32", "language": "hi-IN"},
                    headers={
                        "Host": "voicedesk.example.com",
                        "X-Forwarded-Proto": "https",
                        "Origin": "https://smile32.example",
                        "X-Forwarded-For": "40.0.0.1",
                    },
                )
            self.assertEqual(r.status_code, 200, r.text)
            # The handler passed the synced live data + the (unmodified) base prompt.
            self.assertEqual(captured.get("live_data"), live)
            self.assertEqual(captured.get("custom_system_prompt"), "SECRET_PROMPT_DO_NOT_LEAK")

            # And build_system_prompt actually marks it as authoritative live data.
            marker = "LIVE UPDATED BUSINESS DATA"
            from app.agent.prompt import build_system_prompt as bsp
            prompt = bsp(niche_id="dental", language="hi-IN",
                         custom_system_prompt="SECRET_PROMPT_DO_NOT_LEAK", live_data=live)
            self.assertIn(marker, prompt)
            self.assertIn(live, prompt)
        finally:
            if saved_gemini is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_gemini
            get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Run all
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    unittest.main(verbosity=2)
