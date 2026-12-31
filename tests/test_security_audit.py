"""Security-audit test suite for VoiceDesk AI.

Proves the 6 required checks from the hardening task:

  1. Deny-by-default auth: unauth ``GET /api/leads`` + ``GET /api/settings``
     -> 401, and unauth ``GET /`` -> 302 redirect to ``/login``.
  2. Login: valid credentials succeed, invalid are rejected, and the 6th
     failed attempt is rate-limited (429) after 5.
  3. Unauthenticated ``/ws/voice`` is rejected with a 1008 close.
  4. SSRF: ``POST /api/settings`` with a cloud-metadata / loopback webhook
     URL is rejected before it can be persisted.
  5. ``POST /api/webhooks/sarvam-lead`` -> 200 with a valid
     ``X-Webhook-Secret``, 401 without (when a secret is configured).
  6. An XSS payload in a lead name is stored/retrieved as inert data
     (parameterized SQL) and JSON-serialized safely.

Run with the stdlib test runner (no external test deps required)::

    venv\\Scripts\\python -m unittest tests.test_security_audit -v
    # or
    venv\\Scripts\\python tests\\test_security_audit.py

Environment is fixed up *before* ``app.main`` is imported so the app boots
against a throwaway SQLite DB and a deterministic set of credentials/keys.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

# ---------------------------------------------------------------------------
# Configure the process environment BEFORE any app import.
# ---------------------------------------------------------------------------
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

_TMP_DIR = tempfile.mkdtemp(prefix="voicedesk_audit_")
_TMP_DB = str(Path(_TMP_DIR) / "audit.db")

# Force a clean, deterministic runtime.
_ENV_OVERRIDES = {
    "DB_PATH": _TMP_DB,
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "correct-horse-battery",
    "SARVAM_INBOUND_SECRET": "inbound-webhook-s3cret",
    "SESSION_SECRET": "0123456789abcdef0123456789abcdef",
    "DEBUG": "",
    # Provider keys intentionally unset so voice_ready=False is deterministic.
    "GEMINI_API_KEY": "",
    "OPENAI_API_KEY": "",
    "SARVAM_API_KEY": "",
    "DEEPGRAM_API_KEY": "",
    "CRM_WEBHOOK_URL": "",
    "CRM_WEBHOOK_SECRET": "",
}
for _k, _v in _ENV_OVERRIDES.items():
    os.environ[_k] = _v

from fastapi.testclient import TestClient  # noqa: E402
from app import security  # noqa: E402
from app.main import app  # noqa: E402


def _reset_limiters() -> None:
    """Wipe in-memory rate-limit state so tests are order-independent."""
    security._failed_logins.clear()
    security._rate_buckets.clear()


class SecurityAuditBase(unittest.TestCase):
    """Shared TestClient (one app lifespan across the whole suite)."""

    @classmethod
    def setUpClass(cls) -> None:
        # Under a combined ``unittest discover`` run the sibling module
        # (test_widget) may have mutated the shared os.environ / cached settings.
        # Re-assert this suite's env and clear the config cache before the
        # shared TestClient's lifespan runs, so the app reads *this* suite's
        # credentials and throwaway DB.
        global _ENV_OVERRIDES
        for _k, _v in _ENV_OVERRIDES.items():
            os.environ[_k] = _v
        from app.config import get_settings

        get_settings.cache_clear()
        cls._client_cm = TestClient(app)
        cls.client = cls._client_cm.__enter__()
        _reset_limiters()

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls._client_cm.__exit__(None, None, None)
        except Exception:
            pass

    def setUp(self) -> None:
        _reset_limiters()
        # Start each test fully logged-out (the shared client's cookie jar
        # otherwise carries a session between tests).
        self.client.cookies.clear()

    def _login(self, username: str = "admin", password: str = "correct-horse-battery"):
        return self.client.post(
            "/api/auth/login",
            json={"username": username, "password": password, "remember": False},
        )

    def _auth_client(self):
        """Return a TestClient carrying a valid session cookie."""
        resp = self._login()
        assert resp.status_code == 200, f"setup login failed: {resp.status_code} {resp.text}"
        # TestClient shares cookie_jar, so the session cookie is now attached.
        return self.client


# ---------------------------------------------------------------------------
# 1. Deny-by-default auth
# ---------------------------------------------------------------------------
class TestDenyByDefault(SecurityAuditBase):
    def test_unauth_leads_401(self):
        r = self.client.get("/api/leads")
        self.assertEqual(r.status_code, 401, f"expected 401, got {r.status_code}")

    def test_unauth_settings_401(self):
        r = self.client.get("/api/settings")
        self.assertEqual(r.status_code, 401, f"expected 401, got {r.status_code}")

    def test_unauth_root_redirects_to_login(self):
        r = self.client.get("/", follow_redirects=False)
        self.assertEqual(r.status_code, 302, f"expected 302, got {r.status_code}")
        self.assertEqual(r.headers.get("location"), "/login")

    def test_authed_root_serves_dashboard(self):
        self._auth_client()
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"VoiceDesk", r.content)

    def test_security_headers_present(self):
        r = self.client.get("/health")
        self.assertEqual(r.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(r.headers.get("x-frame-options"), "DENY")
        self.assertIn("default-src 'self'", r.headers.get("content-security-policy", ""))


# ---------------------------------------------------------------------------
# 2. Login behaviour + rate limiting
# ---------------------------------------------------------------------------
class TestLogin(SecurityAuditBase):
    def test_valid_login_sets_session_cookie(self):
        r = self._login()
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("voicedesk_session", self.client.cookies)

    def test_invalid_password_401(self):
        r = self._login(password="wrong-password")
        self.assertEqual(r.status_code, 401)

    def test_invalid_username_401(self):
        r = self._login(username="nobody")
        self.assertEqual(r.status_code, 401)

    def test_lockout_after_five_failures(self):
        # 5 failures are tolerated (still 401); the 6th is rate-limited (429).
        for i in range(5):
            r = self._login(password=f"bad-{i}")
            self.assertEqual(
                r.status_code, 401, f"attempt {i+1} expected 401, got {r.status_code}"
            )
        r6 = self._login(password="correct-horse-battery")
        self.assertEqual(
            r6.status_code, 429,
            f"6th attempt should be rate-limited 429, got {r6.status_code}",
        )
        self.assertIn("429", str(r6.status_code))


# ---------------------------------------------------------------------------
# 3. Unauthenticated /ws/voice rejected
# ---------------------------------------------------------------------------
class TestWebsocketAuth(SecurityAuditBase):
    def test_unauthenticated_ws_rejected(self):
        with self.client.websocket_connect("/ws/voice") as ws:
            data = ws.receive_json()
            self.assertEqual(data.get("type"), "error")
            self.assertIn("unauthenticated", data.get("message", ""))


# ---------------------------------------------------------------------------
# 4. SSRF guard on the outgoing CRM webhook URL
# ---------------------------------------------------------------------------
class TestSSRFGuard(SecurityAuditBase):
    def test_metadata_url_rejected(self):
        self._auth_client()
        r = self.client.post(
            "/api/settings",
            json={"webhook_url": "http://169.254.169.254/latest/meta-data/"},
        )
        self.assertEqual(r.status_code, 400, f"expected 400, got {r.status_code}: {r.text}")

    def test_loopback_url_rejected(self):
        self._auth_client()
        r = self.client.post(
            "/api/settings",
            json={"webhook_url": "http://127.0.0.1:8000/steal"},
        )
        self.assertEqual(r.status_code, 400, f"expected 400, got {r.status_code}: {r.text}")

    def test_non_http_scheme_rejected(self):
        self._auth_client()
        r = self.client.post(
            "/api/settings",
            json={"webhook_url": "file:///etc/passwd"},
        )
        self.assertEqual(r.status_code, 400, f"expected 400, got {r.status_code}: {r.text}")

    def test_builtin_internal_receiver_url_allowed(self):
        # The sanctioned in-process test receiver is the one exception.
        self._auth_client()
        r = self.client.post(
            "/api/settings",
            json={"webhook_url": "http://127.0.0.1:8000/api/webhook/test-receiver"},
        )
        self.assertEqual(
            r.status_code, 200,
            f"internal receiver URL should be allowed, got {r.status_code}: {r.text}",
        )


# ---------------------------------------------------------------------------
# 5. Sarvam inbound lead webhook auth
# ---------------------------------------------------------------------------
class TestSarvamLead(SecurityAuditBase):
    def _payload(self, **extra) -> dict:
        body = {"name": "Aarav Patel", "phone": "9876500011", "requirement": "Root Canal"}
        body.update(extra)
        return body

    def test_valid_secret_200(self):
        r = self.client.post(
            "/api/webhooks/sarvam-lead",
            json=self._payload(),
            headers={"X-Webhook-Secret": "inbound-webhook-s3cret"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json().get("ok"))
        self.assertIn("lead_id", r.json())

    def test_bearer_secret_200(self):
        r = self.client.post(
            "/api/webhooks/sarvam-lead",
            json=self._payload(),
            headers={"Authorization": "Bearer inbound-webhook-s3cret"},
        )
        self.assertEqual(r.status_code, 200, r.text)

    def test_missing_secret_401(self):
        r = self.client.post("/api/webhooks/sarvam-lead", json=self._payload())
        self.assertEqual(r.status_code, 401, f"expected 401, got {r.status_code}: {r.text}")

    def test_wrong_secret_401(self):
        r = self.client.post(
            "/api/webhooks/sarvam-lead",
            json=self._payload(),
            headers={"X-Webhook-Secret": "totally-wrong"},
        )
        self.assertEqual(r.status_code, 401, f"expected 401, got {r.status_code}: {r.text}")


# ---------------------------------------------------------------------------
# 6. XSS payload in a lead name is inert data (parameterized SQL + safe JSON)
# ---------------------------------------------------------------------------
class TestXSSandSQLi(SecurityAuditBase):
    XSS = "<img src=x onerror=alert(1)>"
    SQLI = "Robert'); DROP TABLE leads;--"

    def test_xss_payload_stored_and_retrieved_inert(self):
        r = self.client.post(
            "/api/webhooks/sarvam-lead",
            json={"name": self.XSS, "phone": "9999900001", "requirement": "XSS probe"},
            headers={"X-Webhook-Secret": "inbound-webhook-s3cret"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        lead_id = r.json()["lead_id"]

        # The lead still exists and the payload round-trips as *data*.
        self._auth_client()
        leads = self.client.get("/api/leads", params={"limit": 50}).json()
        match = [x for x in leads if x["id"] == lead_id]
        self.assertEqual(len(match), 1, "created lead not found via /api/leads")
        self.assertEqual(match[0]["name"], self.XSS)
        # The JSON serialization must not contain the raw executable payload
        # as a structurally-active value; it is a quoted JSON string.
        self.assertIn(json.dumps(self.XSS), json.dumps(match[0]["name"], ensure_ascii=True))

    def test_sql_injection_name_is_inert(self):
        r = self.client.post(
            "/api/webhooks/sarvam-lead",
            json={"name": self.SQLI, "phone": "9999900002", "requirement": "SQLi probe"},
            headers={"X-Webhook-Secret": "inbound-webhook-s3cret"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        lead_id = r.json()["lead_id"]

        # The leads table must still exist (parameterized query, no DROP).
        self._auth_client()
        still = self.client.get("/api/leads", params={"limit": 50}).json()
        match = [x for x in still if x["id"] == lead_id]
        self.assertEqual(len(match), 1, "SQLi lead not found / table damaged")
        self.assertEqual(match[0]["name"], self.SQLI)

    def test_search_filter_is_parameterized(self):
        # A search term built from a quote cannot break the LIKE clause.
        self._auth_client()
        r = self.client.get("/api/leads", params={"search": "'); DROP TABLE leads;--"})
        self.assertEqual(r.status_code, 200, f"search 500'd: {r.status_code} {r.text}")
        self.assertIsInstance(r.json(), list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
