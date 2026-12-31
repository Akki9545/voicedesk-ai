"""Phase 1A tests: Multi-Client 1-Click Onboarding.

Covers:
  1. Idempotent SQLite ``clients`` table and safe ``leads.client_id`` migration
     preserving pre-existing rows.
  2. Strict origin sanitizer (URL -> scheme://host[:port], https or localhost/127.0.0.1,
     rejecting spaces, semicolons, quotes, newlines, and ``*``).
  3. Protected admin CRUD API (``/api/clients``): 401 unauth, auto-slug,
     lead_count, embed_code, demo_url, PATCH, DELETE, SSRF webhook rejection,
     invalid hex brand_color rejection.
  4. Dynamic cached allowlist: creating a client auto-allows its origin in
     ``/widget-frame`` CSP ``frame-ancestors``, ``/api/widget/token``,
     ``/api/widget/chat``, and ``/ws/widget-voice`` with zero redeploy; pausing
     or deleting immediately invalidates it.
  5. Universal 1-line embed ``GET /widget.js?client=<slug>`` passes
     ``node --check`` when active and returns a 200 no-op JS comment when paused
     or missing.
  6. Tenant enforcement when ``client``/``client_id`` is passed: 403 when paused
     on ``/widget-frame``, ``/api/widget/token``, ``/api/widget/chat`` (and 1008
     on ``/ws/widget-voice``); per-client origin isolation; ``mode`` hiding/gating;
     custom ``system_prompt`` override with niche fallback; ``leads.client_id``
     persisted; per-client ``webhook_url`` used when set.
  7. Public shareable pitch demo page ``GET /demo/{slug}``: 200 when active
     (no login redirect), 404 when paused or missing, XSS-escaped.
  8. Legacy ``clinic.softwarepro.online`` flow (no ``?client=``) stays intact.

Run with:
    venv\\Scripts\\python -m unittest tests.test_clients -v
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

_TMP_DIR = tempfile.mkdtemp(prefix="voicedesk_clients_")
_TMP_DB = str(Path(_TMP_DIR) / "clients.db")

_ENV_OVERRIDES = {
    "DB_PATH": _TMP_DB,
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "clients-test-password",
    "SARVAM_INBOUND_SECRET": "inbound-clients-s3cret",
    "SESSION_SECRET": "clientstestsess0123456789abcdef",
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
from app.agent.prompt import build_system_prompt  # noqa: E402
from app.main import app  # noqa: E402


def _reset_state() -> None:
    security._reset_for_widget_tests()
    security._failed_logins.clear()
    security._rate_buckets.clear()
    db.invalidate_client_origins_cache()


class ClientsTestBase(unittest.TestCase):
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
        # Clean clients and leads between tests for strict isolation.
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
            json={"username": "admin", "password": "clients-test-password", "remember": False},
        )
        assert r.status_code == 200, f"login failed: {r.status_code} {r.text}"
        return self.client

    def _create_client(self, **overrides):
        self._auth_client()
        payload = {
            "business_name": "Smile 32 Dental",
            "niche": "dental_clinic",
            "allowed_origins": "https://smile32.example/rates",
            "brand_color": "#0d9488",
            "default_language": "hi-IN",
            "max_seconds": 45,
            "mode": "both",
        }
        payload.update(overrides)
        return self.client.post(
            "/api/clients",
            json=payload,
            headers={"Host": "voicedesk.example.com", "X-Forwarded-Proto": "https"},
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
# 1. SQLite migration & schema safety
# ---------------------------------------------------------------------------
class TestMigration(unittest.TestCase):
    def test_idempotent_migration_adds_client_id_without_data_loss(self):
        with tempfile.TemporaryDirectory(prefix="vd_mig_") as tmp:
            legacy_db = Path(tmp) / "legacy.db"
            conn = sqlite3.connect(str(legacy_db))
            conn.executescript(
                """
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
                    notes             TEXT NOT NULL DEFAULT '',
                    lead_status       TEXT NOT NULL DEFAULT 'new',
                    webhook_status    TEXT NOT NULL DEFAULT 'not_configured',
                    webhook_http_code INTEGER,
                    webhook_response  TEXT,
                    created_at        TEXT NOT NULL
                );
                INSERT INTO leads (
                    id, call_id, niche, business_name, language, name, phone,
                    requirement, preferred_slot, notes, lead_status, webhook_status, created_at
                ) VALUES (
                    'legacy-lead-1', NULL, 'dental', 'Old Clinic', 'hi-IN',
                    'Existing Patient', '9876500000', 'Cleaning', 'Tomorrow', '',
                    'new', 'not_configured', '2026-01-01T00:00:00+00:00'
                );
                """
            )
            conn.commit()
            conn.close()

            # Running init_db twice must be fully idempotent.
            db.init_db(db_path=legacy_db)
            db.init_db(db_path=legacy_db)

            conn = sqlite3.connect(str(legacy_db))
            try:
                lead_cols = [r[1] for r in conn.execute("PRAGMA table_info(leads)").fetchall()]
                self.assertIn("source", lead_cols)
                self.assertIn("client_id", lead_cols)
                row = conn.execute("SELECT name, client_id FROM leads WHERE id='legacy-lead-1'").fetchone()
                self.assertEqual(row, ("Existing Patient", None))
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                self.assertIn("clients", tables)
            finally:
                conn.close()


# ---------------------------------------------------------------------------
# 2. Origin sanitizer unit tests
# ---------------------------------------------------------------------------
class TestOriginSanitizer(unittest.TestCase):
    def test_valid_origins_normalized(self):
        self.assertEqual(
            widget.sanitize_origin("https://clinic.softwarepro.online/rates?tab=1#top"),
            "https://clinic.softwarepro.online",
        )
        self.assertEqual(
            widget.sanitize_origin("HTTPS://Smile32.Example:443/booking"),
            "https://smile32.example",
        )
        self.assertEqual(
            widget.sanitize_origin("https://app.example.com:8443/path"),
            "https://app.example.com:8443",
        )
        self.assertEqual(
            widget.sanitize_origin("http://localhost:3000/demo"),
            "http://localhost:3000",
        )
        self.assertEqual(
            widget.sanitize_origin("http://127.0.0.1:8000/page"),
            "http://127.0.0.1:8000",
        )

    def test_malicious_and_invalid_origins_rejected(self):
        bad_inputs = [
            "*",
            "https://*.example.com",
            "https://example.com; script-src 'unsafe-inline'",
            "https://example.com 'self'",
            'https://example.com" onmouseover="alert(1)',
            "https://example.com\r\nX-Injected: 1",
            "https://example.com\nhttps://evil.com",
            "http://insecure.example.com",
            "javascript:alert(1)",
            "https://user:pass@example.com",
            "example.com",
            "",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    widget.sanitize_origin(bad)

    def test_sanitize_brand_color(self):
        self.assertEqual(widget.sanitize_brand_color("#0D9488"), "#0d9488")
        self.assertEqual(widget.sanitize_brand_color("#AbC"), "#aabbcc")
        for bad in ("red", "red;background:url(x)", "#12345", "#ggg", "rgb(0,0,0)"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    widget.sanitize_brand_color(bad)


# ---------------------------------------------------------------------------
# 3. Admin CRUD API & auth protection
# ---------------------------------------------------------------------------
class TestClientsAPI(ClientsTestBase):
    def test_clients_routes_require_admin_auth(self):
        self.assertEqual(self.client.get("/api/clients").status_code, 401)
        self.assertEqual(self.client.get("/api/clients/smile32").status_code, 401)
        self.assertEqual(self.client.post("/api/clients", json={"business_name": "X"}).status_code, 401)
        self.assertEqual(self.client.patch("/api/clients/smile32", json={"is_active": 0}).status_code, 401)
        self.assertEqual(self.client.delete("/api/clients/smile32").status_code, 401)

    def test_crud_lifecycle_and_lead_count(self):
        r = self._create_client(
            business_name="Smile 32 Dental",
            allowed_origins="https://smile32.example/rates, http://localhost:3000/test",
            brand_color="#ABC",
        )
        self.assertEqual(r.status_code, 201, r.text)
        body = r.json()
        self.assertEqual(body["slug"], "smile-32-dental")
        self.assertEqual(body["allowed_origins"], "https://smile32.example,http://localhost:3000")
        self.assertEqual(body["brand_color"], "#aabbcc")
        self.assertEqual(body["is_active"], 1)
        self.assertEqual(body["lead_count"], 0)
        # Verify legacy clinic flow still unbroken (checked below)
        self.assertIn("https://voicedesk.example.com/widget.js?client=smile-32-dental", body["embed_code"])
        self.assertIn("async></script>", body["embed_code"])
        self.assertEqual(body["demo_url"], "https://voicedesk.example.com/demo/smile-32-dental")

        # Duplicate business_name auto-generates unique slug.
        r_dup = self._create_client(business_name="Smile 32 Dental")
        self.assertEqual(r_dup.status_code, 201, r_dup.text)
        self.assertEqual(r_dup.json()["slug"], "smile-32-dental-2")

        # Save a lead linked to the first client and verify lead_count updates.
        db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Smile 32 Dental",
            language="hi-IN",
            name="Aarav",
            client_id="smile-32-dental",
        )
        listing = self.client.get("/api/clients").json()
        by_slug = {c["slug"]: c for c in listing}
        self.assertEqual(by_slug["smile-32-dental"]["lead_count"], 1)
        self.assertEqual(by_slug["smile-32-dental-2"]["lead_count"], 0)

        # PATCH partial update.
        p = self.client.patch(
            "/api/clients/smile-32-dental",
            json={"is_active": 0, "mode": "chat", "brand_color": "#0d9488"},
        )
        self.assertEqual(p.status_code, 200, p.text)
        self.assertEqual(p.json()["is_active"], 0)
        self.assertEqual(p.json()["mode"], "chat")
        self.assertEqual(p.json()["brand_color"], "#0d9488")

        # DELETE removes client cleanly without deleting leads.
        d = self.client.delete("/api/clients/smile-32-dental")
        self.assertEqual(d.status_code, 200, d.text)
        self.assertTrue(d.json()["ok"])
        self.assertEqual(self.client.get("/api/clients/smile-32-dental").status_code, 404)
        self.assertEqual(len(db.list_leads()), 1)

    def test_malicious_origin_color_and_ssrf_webhook_rejected(self):
        self._auth_client()
        for bad_origin in (
            "https://evil.com; script-src 'unsafe-inline'",
            "*",
            "https://*.example.com",
            "https://evil.com\r\nX-Test: 1",
            "http://insecure.example.com",
        ):
            r = self._create_client(allowed_origins=bad_origin)
            self.assertIn(r.status_code, (400, 422), f"expected 400/422 for {bad_origin!r}, got {r.status_code}: {r.text}")

        r_color = self._create_client(brand_color="red;background:url(x)")
        self.assertIn(r_color.status_code, (400, 422), r_color.text)

        r_color_short = self._create_client(brand_color="#12345")
        self.assertEqual(r_color_short.status_code, 400, r_color_short.text)

        r_ssrf = self._create_client(webhook_url="http://169.254.169.254/latest/meta-data/")
        self.assertEqual(r_ssrf.status_code, 400, r_ssrf.text)

        r_ssrf2 = self._create_client(webhook_url="http://127.0.0.1:8000/internal")
        self.assertEqual(r_ssrf2.status_code, 400, r_ssrf2.text)

    def test_all_onboarding_niche_templates_accepted(self):
        templates = (
            "dental",
            "real_estate",
            "salon_spa",
            "coaching",
            "hospital",
            "software_agency",
            "general",
        )
        for niche in templates:
            with self.subTest(niche=niche):
                r = self._create_client(
                    business_name=f"Demo {niche.replace('_', ' ').title()}",
                    niche=niche,
                    allowed_origins=f"https://{niche.replace('_', '-')}.example.com",
                )
                self.assertEqual(r.status_code, 201, f"{niche}: {r.status_code} {r.text}")
                self.assertEqual(r.json()["niche"], niche)

    def test_leads_filter_by_client_id(self):
        self._auth_client()
        self._create_client(slug="alpha-clinic", business_name="Alpha Clinic", allowed_origins="https://alpha.example")
        self._create_client(slug="beta-studio", business_name="Beta Studio", allowed_origins="https://beta.example")

        db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Alpha Clinic",
            language="hi-IN",
            name="Alpha Lead",
            client_id="alpha-clinic",
        )
        db.save_lead(
            call_id=None,
            niche="salon_spa",
            business_name="Beta Studio",
            language="en-IN",
            name="Beta Lead",
            client_id="beta-studio",
        )
        db.save_lead(
            call_id=None,
            niche="dental",
            business_name="Legacy Clinic",
            language="hi-IN",
            name="Legacy Lead",
            client_id=None,
        )

        all_leads = self.client.get("/api/leads").json()
        self.assertEqual(len(all_leads), 3)

        alpha_leads = self.client.get("/api/leads", params={"client_id": "alpha-clinic"}).json()
        self.assertEqual([l["name"] for l in alpha_leads], ["Alpha Lead"])

        beta_leads = self.client.get("/api/leads", params={"client_id": "BETA-STUDIO"}).json()
        self.assertEqual([l["name"] for l in beta_leads], ["Beta Lead"])

        none_leads = self.client.get("/api/leads", params={"client_id": "nonexistent"}).json()
        self.assertEqual(none_leads, [])

    def test_dashboard_clients_ui_requires_auth_and_has_valid_js(self):
        # Unauthenticated dashboard root must still redirect to /login.
        self.client.cookies.clear()
        unauth = self.client.get("/", follow_redirects=False)
        self.assertEqual(unauth.status_code, 302)
        self.assertEqual(unauth.headers.get("location"), "/login")

        self._auth_client()
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.text

        for marker in (
            'data-view="clients"',
            'id="view-clients"',
            'id="addClientBtn"',
            'id="clientsGrid"',
            'id="clientModal"',
            'id="clientForm"',
            'id="clientReadyPanel"',
            "Client Ready!",
            'id="copyReadyEmbedBtn"',
            'id="copyReadyDemoBtn"',
            'id="deleteClientModal"',
            'id="leadClientFilter"',
            'value="dental"',
            'value="real_estate"',
            'value="salon_spa"',
            'value="coaching"',
            'value="hospital"',
            'value="software_agency"',
            'value="general"',
            'id="clientSystemPrompt"',
            "Leave blank to use default niche prompt, or paste clinic timings/pricing/rules",
            'id="clientWebhookUrl"',
        ):
            self.assertIn(marker, html, f"missing expected dashboard UI marker: {marker}")

        # Verify every <script> block in dashboard HTML has valid JS syntax.
        scripts = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", html)
        self.assertEqual(len(scripts), 1, f"expected 1 inline script block, found {len(scripts)}")
        self._assert_valid_js(scripts[0].encode("utf-8"))

        # Validate HTML markup (outside <script>...</script>) has no inline handler attrs,
        # no duplicate IDs, and perfectly balanced tags including </body></html>.
        markup = html.split("<script>", 1)[0] + html.split("</script>", 1)[1]
        self.assertIsNone(re.search(r"\bon(click|change|input|submit)\s*=", markup, re.IGNORECASE))
        ids = re.findall(r'\bid="([^"]+)"', markup)
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        self.assertEqual(dupes, [], f"duplicate HTML ids found: {dupes}")

        from html.parser import HTMLParser

        void_tags = {"meta", "link", "input", "br", "hr", "img", "path", "circle", "line", "rect", "polyline", "polygon", "source"}
        stack: list[str] = []
        tag_errors: list[str] = []

        class _TagChecker(HTMLParser):
            def handle_starttag(self, tag: str, attrs) -> None:
                if tag not in void_tags:
                    stack.append(tag)

            def handle_endtag(self, tag: str) -> None:
                if tag in void_tags:
                    return
                if not stack or stack[-1] != tag:
                    tag_errors.append(f"unexpected </{tag}> (stack tail: {stack[-3:]})")
                else:
                    stack.pop()

        _TagChecker().feed(markup)
        self.assertEqual(tag_errors, [], f"HTML tag errors: {tag_errors}")
        self.assertEqual(stack, [], f"Unclosed HTML tags: {stack}")


# ---------------------------------------------------------------------------
# 4. Dynamic allowlist, pause kill-switch, universal widget.js, and demo page
# ---------------------------------------------------------------------------
class TestDynamicEmbedAndDemo(ClientsTestBase):
    def _prod_headers(self, *, origin: str | None = None, ip: str = "198.51.100.10") -> dict[str, str]:
        h = {
            "Host": "voicedesk.example.com",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": ip,
        }
        if origin is not None:
            h["Origin"] = origin
        return h

    def test_create_client_auto_allows_origin_in_csp_and_pause_revokes(self):
        # Before creating the client, origin is not in global CSP.
        before = self.client.get("/widget-frame", headers=self._prod_headers())
        self.assertNotIn("https://smile32.example", before.headers.get("content-security-policy", ""))

        r = self._create_client(
            slug="smile32-dental",
            business_name="Smile 32 Dental",
            allowed_origins="https://smile32.example/contact",
        )
        self.assertEqual(r.status_code, 201, r.text)

        # Immediately present in both global /widget-frame and client /widget-frame CSP.
        after_global = self.client.get("/widget-frame", headers=self._prod_headers())
        self.assertEqual(after_global.status_code, 200)
        self.assertIn("https://smile32.example", after_global.headers.get("content-security-policy", ""))
        self.assertIn("https://clinic.softwarepro.online", after_global.headers.get("content-security-policy", ""))

        after_client = self.client.get("/widget-frame?client=smile32-dental", headers=self._prod_headers())
        self.assertEqual(after_client.status_code, 200)
        csp = after_client.headers.get("content-security-policy", "")
        self.assertIn("frame-ancestors 'self' https://smile32.example", csp)
        # Tenant isolation: legacy global origin is NOT allowed to frame smile32-dental.
        self.assertNotIn("https://clinic.softwarepro.online", csp)
        self.assertIn("Smile 32 Dental", after_client.text)
        self.assertIn("#0d9488", after_client.text)
        self.assertNotIn("__WIDGET_CLIENT_DATA__", after_client.text)

        # Inline JS of client /widget-frame passes node --check.
        match = re.search(r"<script>([\s\S]*?)</script>", after_client.text)
        self.assertIsNotNone(match)
        self._assert_valid_js(match.group(1).encode("utf-8"))

        # Pausing client revokes it immediately from global CSP and returns 403 on client frame.
        self.client.patch("/api/clients/smile32-dental", json={"is_active": 0})
        after_pause_global = self.client.get("/widget-frame", headers=self._prod_headers())
        self.assertNotIn("https://smile32.example", after_pause_global.headers.get("content-security-policy", ""))
        after_pause_client = self.client.get("/widget-frame?client=smile32-dental", headers=self._prod_headers())
        self.assertEqual(after_pause_client.status_code, 403)

    def test_widget_js_client_passes_node_check_and_pauses_cleanly(self):
        self._create_client(
            slug="smile32-dental",
            business_name="Smile 32 Dental",
            allowed_origins="https://smile32.example",
            brand_color="#0d9488",
            mode="chat",
            default_language="en-IN",
            max_seconds=40,
        )

        # Active client returns valid JS with client settings and iframe target.
        js_resp = self.client.get("/widget.js?client=smile32-dental", headers=self._prod_headers())
        self.assertEqual(js_resp.status_code, 200)
        self.assertIn("application/javascript", js_resp.headers.get("content-type", ""))
        body = js_resp.text
        self.assertIn('"slug": "smile32-dental"', body)
        self.assertIn('"business_name": "Smile 32 Dental"', body)
        self.assertIn('"brand_color": "#0d9488"', body)
        self.assertIn('"mode": "chat"', body)
        self.assertIn('"default_language": "en-IN"', body)
        self.assertIn('"max_seconds": 40', body)
        self.assertIn("frameParams.set('client', cfg.client)", body)
        self.assertNotIn("__WIDGET_CLIENT_CONFIG__", body)
        self.assertNotIn("__WIDGET_SERVER_ORIGIN__", body)
        self.assertNotIn("sandbox", body)
        self._assert_valid_js(js_resp.content)

        # Paused client returns 200 no-op comment.
        self.client.patch("/api/clients/smile32-dental", json={"is_active": 0})
        paused_resp = self.client.get("/widget.js?client=smile32-dental", headers=self._prod_headers())
        self.assertEqual(paused_resp.status_code, 200)
        self.assertIn("paused or unavailable", paused_resp.text)
        self._assert_valid_js(paused_resp.content)

        # Missing client returns 200 no-op comment.
        missing_resp = self.client.get("/widget.js?client=does-not-exist", headers=self._prod_headers())
        self.assertEqual(missing_resp.status_code, 200)
        self.assertIn("paused or unavailable", missing_resp.text)

    def test_pause_blocks_token_chat_and_ws_with_403_and_1008(self):
        self._create_client(
            slug="smile32-dental",
            business_name="Smile 32 Dental",
            allowed_origins="https://smile32.example",
            max_seconds=45,
        )

        # Active client can mint token (uses client's 45s cap and binds client=).
        tok_ok = self.client.post(
            "/api/widget/token",
            json={"client": "smile32-dental"},
            headers=self._prod_headers(origin="https://smile32.example", ip="198.51.100.21"),
        )
        self.assertEqual(tok_ok.status_code, 200, tok_ok.text)
        self.assertEqual(tok_ok.json()["max_seconds"], 45)
        self.assertEqual(tok_ok.json()["client"], "smile32-dental")
        self.assertIn("client=smile32-dental", tok_ok.json()["ws_url"])

        # Cross-tenant isolation: legacy clinic origin cannot request smile32 token.
        tok_cross = self.client.post(
            "/api/widget/token",
            json={"client": "smile32-dental"},
            headers=self._prod_headers(origin="https://clinic.softwarepro.online", ip="198.51.100.22"),
        )
        self.assertEqual(tok_cross.status_code, 403, tok_cross.text)

        # Self origin (/demo/smile32-dental) IS allowed even with parent_origin=self.
        tok_demo = self.client.post(
            "/api/widget/token",
            json={"client": "smile32-dental", "parent_origin": "https://voicedesk.example.com"},
            headers=self._prod_headers(origin="https://voicedesk.example.com", ip="198.51.100.23"),
        )
        self.assertEqual(tok_demo.status_code, 200, tok_demo.text)

        # Pause client -> token, chat, and previously issued WS token are ALL blocked.
        self.client.patch("/api/clients/smile32-dental", json={"is_active": 0})
        tok_paused = self.client.post(
            "/api/widget/token",
            json={"client": "smile32-dental"},
            headers=self._prod_headers(origin="https://smile32.example", ip="198.51.100.24"),
        )
        self.assertEqual(tok_paused.status_code, 403, tok_paused.text)

        chat_paused = self.client.post(
            "/api/widget/chat",
            json={"message": "Hello", "client_id": "smile32-dental"},
            headers=self._prod_headers(origin="https://smile32.example", ip="198.51.100.24"),
        )
        self.assertEqual(chat_paused.status_code, 403, chat_paused.text)

        parsed = urlparse(tok_ok.json()["ws_url"])
        with self.client.websocket_connect(
            f"{parsed.path}?{parsed.query}",
            headers=self._prod_headers(origin="https://smile32.example", ip="198.51.100.21"),
        ) as ws:
            msg = ws.receive_json()
            self.assertEqual(msg.get("code"), 1008)
            self.assertIn("paused", msg.get("message", ""))

    def test_chat_uses_custom_prompt_mode_gate_and_saves_client_id(self):
        saved_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        from app.config import get_settings

        get_settings.cache_clear()
        try:
            self._create_client(
                slug="smile32-dental",
                business_name="Smile 32 Dental",
                allowed_origins="https://smile32.example",
                mode="chat",
                system_prompt="You are Dr. Meera's assistant. Root canal costs Rs 4,500 fixed.",
                default_language="en-IN",
            )

            # mode="chat" blocks voice token endpoint with 403.
            r_voice = self.client.post(
                "/api/widget/token",
                json={"client": "smile32-dental"},
                headers=self._prod_headers(origin="https://smile32.example", ip="198.51.100.30"),
            )
            self.assertEqual(r_voice.status_code, 403, r_voice.text)

            # GET /api/widget/config?client= returns client settings and 403 when paused.
            r_cfg = self.client.get("/api/widget/config?client=smile32-dental")
            self.assertEqual(r_cfg.status_code, 200, r_cfg.text)
            self.assertEqual(r_cfg.json()["mode"], "chat")
            self.assertEqual(r_cfg.json()["business_name"], "Smile 32 Dental")
            self.assertNotIn("system_prompt", r_cfg.json())
            self.assertNotIn("webhook_url", r_cfg.json())

            # mode="voice" blocks chat endpoint with 403.
            self._create_client(
                slug="voice-only-clinic",
                business_name="Voice Only Clinic",
                allowed_origins="https://voiceonly.example",
                mode="voice",
            )
            r_chat_blocked = self.client.post(
                "/api/widget/chat",
                json={"message": "Hello", "client": "voice-only-clinic"},
                headers=self._prod_headers(origin="https://voiceonly.example", ip="198.51.100.30"),
            )
            self.assertEqual(r_chat_blocked.status_code, 403, r_chat_blocked.text)

            # Verify per-client webhook_url overrides global resolution.
            from app.webhooks.lead_sync import resolve_webhook_config

            self._create_client(
                slug="hooked-clinic",
                business_name="Hooked Clinic",
                allowed_origins="https://hooked.example",
                webhook_url="http://127.0.0.1:8000/api/webhook/test-receiver",
            )
            wh_url, wh_secret = resolve_webhook_config(client_id="hooked-clinic")
            self.assertEqual(wh_url, "http://127.0.0.1:8000/api/webhook/test-receiver")
            self.assertEqual(wh_secret, "")

            # Verify custom system prompt overrides default niche prompt body.
            custom_p = build_system_prompt(
                niche_id="dental",
                business_name="Smile 32 Dental",
                language="en-IN",
                custom_system_prompt="You are Dr. Meera's assistant. Root canal costs Rs 4,500 fixed.",
            )
            self.assertIn("Dr. Meera's assistant", custom_p)
            self.assertNotIn("₹3,500 – ₹8,000", custom_p)

            captured_kwargs: list[dict] = []

            async def _stub(s, user_text, history, **kwargs):
                captured_kwargs.append(kwargs)
                return {
                    "provider": "gemini",
                    "model": "gemini-test",
                    "niche": kwargs["niche_id"],
                    "language": kwargs["language"],
                    "business_name": kwargs["business_name"],
                    "reply": "Root canal is Rs 4,500 fixed.",
                    "lead_calls": [
                        {
                            "name": "save_lead",
                            "args": {
                                "name": "Rohan Kulkarni",
                                "phone": "9876543210",
                                "requirement": "Root Canal",
                                "preferred_slot": "Tomorrow 6 PM",
                            },
                        }
                    ],
                }

            with mock.patch("app.main._test_chat_gemini", new=_stub):
                r_chat = self.client.post(
                    "/api/widget/chat",
                    json={"message": "Root canal price?", "client": "smile32-dental"},
                    headers=self._prod_headers(origin="https://smile32.example", ip="198.51.100.31"),
                )
            self.assertEqual(r_chat.status_code, 200, r_chat.text)
            body = r_chat.json()
            self.assertEqual(body["client"], "smile32-dental")
            self.assertEqual(body["business_name"], "Smile 32 Dental")
            self.assertEqual(body["language"], "en-IN")
            self.assertEqual(captured_kwargs[0]["custom_system_prompt"], "You are Dr. Meera's assistant. Root canal costs Rs 4,500 fixed.")
            self.assertEqual(body["saved_leads"][0]["client_id"], "smile32-dental")

            lead = db.get_lead(body["saved_leads"][0]["id"])
            self.assertEqual(lead["client_id"], "smile32-dental")
            self.assertEqual(lead["source"], "website_widget_chat")
        finally:
            if saved_key is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = saved_key
            get_settings.cache_clear()

    def test_demo_page_public_200_active_404_paused_and_xss_safe(self):
        self._create_client(
            slug="smile32-demo",
            business_name="Smile 32 <script>alert(1)</script>",
            brand_color="#0d9488",
            allowed_origins="",
        )
        # Unauthenticated request must NOT redirect to /login.
        self.client.cookies.clear()
        r = self.client.get("/demo/smile32-demo", follow_redirects=False)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("Live AI Receptionist Preview", r.text)
        self.assertIn("Software Pro / VoiceDesk AI", r.text)
        self.assertIn("#0d9488", r.text)
        self.assertIn('<script src="/widget.js?client=smile32-demo"></script>', r.text)
        # XSS payload must be HTML-escaped.
        self.assertNotIn("<script>alert(1)</script>", r.text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", r.text)

        # Pause -> 404 clean page.
        self._auth_client()
        self.client.patch("/api/clients/smile32-demo", json={"is_active": 0})
        self.client.cookies.clear()
        r_paused = self.client.get("/demo/smile32-demo", follow_redirects=False)
        self.assertEqual(r_paused.status_code, 404)

        # Unknown slug -> 404.
        r_missing = self.client.get("/demo/nonexistent-clinic", follow_redirects=False)
        self.assertEqual(r_missing.status_code, 404)

    def test_legacy_clinic_softwarepro_flow_unbroken(self):
        js_resp = self.client.get("/widget.js", headers=self._prod_headers())
        self.assertEqual(js_resp.status_code, 200)
        self.assertIn("const WIDGET_CLIENT_CONFIG = null;", js_resp.text)
        self.assertNotIn("__WIDGET_CLIENT_CONFIG__", js_resp.text)
        self._assert_valid_js(js_resp.content)

        frame_resp = self.client.get(
            "/widget-frame",
            params={"niche": "dental_clinic", "parent_origin": "https://clinic.softwarepro.online"},
            headers=self._prod_headers(),
        )
        self.assertEqual(frame_resp.status_code, 200)
        self.assertIn(
            "frame-ancestors 'self' https://clinic.softwarepro.online",
            frame_resp.headers.get("content-security-policy", ""),
        )
        self.assertNotIn("x-frame-options", {k.lower() for k in frame_resp.headers})

        tok_resp = self.client.post(
            "/api/widget/token",
            json={"niche": "dental_clinic", "language": "hi-IN", "parent_origin": "https://clinic.softwarepro.online"},
            headers=self._prod_headers(origin="https://voicedesk.example.com", ip="198.51.100.50"),
        )
        self.assertEqual(tok_resp.status_code, 200, tok_resp.text)
        self.assertEqual(tok_resp.json()["max_seconds"], 60)
        self.assertNotIn("client=", tok_resp.json()["ws_url"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
