"""Lightweight SQLite persistence layer for calls, leads, and runtime settings.

Stores data in the SQLite file resolved from the ``DB_PATH`` environment
variable (default ``data/voice_saas.db`` under the project root) — created
automatically on startup, parent directory included. Set ``DB_PATH`` to an
absolute path (e.g. a cloud volume mounted at ``/data/voice_saas.db``) for
24x7 deployments. Uses Python's built-in ``sqlite3`` module and is safe for
concurrent FastAPI async handlers and background webhook tasks via WAL mode,
busy timeouts, and a write lock.
"""

from __future__ import annotations

import datetime as _dt
import json
import math
import os
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from app.agent.niches import DEFAULT_LANGUAGE, DEFAULT_NICHE_ID
from app.config import get_settings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"


def _resolve_db_path() -> Path:
    """Resolve the SQLite path from ``DB_PATH`` (env) or the local default.

    A relative value is anchored to the project root; an absolute value (e.g.
    a cloud volume mounted at ``/data/voice_saas.db``) is used verbatim. The
    parent directory is created on startup via :func:`init_db`.
    """
    raw = os.environ.get("DB_PATH", "").strip()
    if raw:
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = PROJECT_ROOT / candidate
        return candidate
    return DATA_DIR / "voice_saas.db"


DB_PATH = _resolve_db_path()

VALID_CHANNELS = frozenset({"voice", "text"})
VALID_CALL_STATUSES = frozenset({"active", "completed", "error"})
VALID_LEAD_STATUSES = frozenset({"new", "contacted", "converted"})
VALID_LEAD_PIPELINE_STATUSES = frozenset({"new", "contacted", "booked", "closed"})
VALID_LEAD_SCORES = frozenset({"hot", "warm", "cold", "spam"})
VALID_WEBHOOK_STATUSES = frozenset({"not_configured", "pending", "sent", "failed"})
VALID_CLIENT_MODES = frozenset({"both", "voice", "chat"})

SETTING_KEYS: tuple[str, ...] = (
    "webhook_url",
    "webhook_secret",
    "default_business_name",
    "default_niche",
    "default_language",
)

_WRITE_LOCK = threading.RLock()
_ORIGINS_CACHE_LOCK = threading.Lock()
_ACTIVE_CLIENT_ORIGINS_CACHE: dict[str, tuple[str, ...]] = {}


def invalidate_client_origins_cache(*, db_path: Path | None = None) -> None:
    """Clear the cached active client origins (all DBs when ``db_path`` is None)."""
    with _ORIGINS_CACHE_LOCK:
        if db_path is None:
            _ACTIVE_CLIENT_ORIGINS_CACHE.clear()
        else:
            _ACTIVE_CLIENT_ORIGINS_CACHE.pop(str(Path(db_path).resolve()), None)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def current_usage_month(*, now: _dt.datetime | None = None) -> str:
    """Return current UTC billing/usage month formatted as ``YYYY-MM``."""
    dt = now if now is not None else _dt.datetime.now(_dt.timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc).strftime("%Y-%m")


def _parse_iso(ts: str | None) -> _dt.datetime | None:
    if not ts:
        return None
    try:
        parsed = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    target = Path(db_path) if db_path is not None else DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Path | None = None) -> Path:
    """Create tables/indexes idempotently and seed default settings from ``.env``."""
    target = Path(db_path) if db_path is not None else DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)

    s = get_settings()
    defaults: dict[str, str] = {
        "webhook_url": s.crm_webhook_url or "",
        "webhook_secret": s.crm_webhook_secret or "",
        "default_business_name": s.business_name or "",
        "default_niche": DEFAULT_NICHE_ID,
        "default_language": DEFAULT_LANGUAGE,
    }
    now = utc_now_iso()

    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS calls (
                    id              TEXT PRIMARY KEY,
                    channel         TEXT NOT NULL CHECK (channel IN ('voice', 'text')),
                    niche           TEXT NOT NULL,
                    business_name   TEXT NOT NULL,
                    language        TEXT NOT NULL,
                    speaker         TEXT,
                    started_at      TEXT NOT NULL,
                    ended_at        TEXT,
                    duration_sec    REAL,
                    transcript_json TEXT NOT NULL DEFAULT '[]',
                    lead_id         TEXT,
                    status          TEXT NOT NULL DEFAULT 'active'
                                    CHECK (status IN ('completed', 'active', 'error'))
                );

                CREATE TABLE IF NOT EXISTS leads (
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
                    transcript        TEXT NOT NULL DEFAULT '',
                    source            TEXT NOT NULL DEFAULT 'voice',
                    client_id         TEXT,
                    status            TEXT NOT NULL DEFAULT 'new'
                                      CHECK (status IN ('new', 'contacted', 'booked', 'closed')),
                    score             TEXT NOT NULL DEFAULT 'warm'
                                      CHECK (score IN ('hot', 'warm', 'cold', 'spam')),
                    summary           TEXT NOT NULL DEFAULT '',
                    lead_status       TEXT NOT NULL DEFAULT 'new'
                                      CHECK (lead_status IN ('new', 'contacted', 'converted')),
                    webhook_status    TEXT NOT NULL DEFAULT 'not_configured'
                                      CHECK (webhook_status IN ('not_configured', 'pending', 'sent', 'failed')),
                    webhook_http_code INTEGER,
                    webhook_response  TEXT,
                    created_at        TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS clients (
                    slug                     TEXT PRIMARY KEY,
                    business_name            TEXT NOT NULL,
                    niche                    TEXT NOT NULL DEFAULT 'dental_clinic',
                    allowed_origins          TEXT NOT NULL DEFAULT '',
                    system_prompt            TEXT NOT NULL DEFAULT '',
                    brand_color              TEXT NOT NULL DEFAULT '#6366f1',
                    default_language         TEXT NOT NULL DEFAULT 'hi-IN',
                    max_seconds              INTEGER NOT NULL DEFAULT 60,
                    mode                     TEXT NOT NULL DEFAULT 'both'
                                             CHECK (mode IN ('both', 'voice', 'chat')),
                    webhook_url              TEXT NOT NULL DEFAULT '',
                    is_active                INTEGER NOT NULL DEFAULT 1
                                             CHECK (is_active IN (0, 1)),
                    monthly_voice_limit_mins INTEGER NOT NULL DEFAULT 150,
                    voice_seconds_used       INTEGER NOT NULL DEFAULT 0,
                    usage_month              TEXT NOT NULL DEFAULT '',
                    notify_phone             TEXT NOT NULL DEFAULT '',
                    quick_chips              TEXT NOT NULL DEFAULT '',
                    portal_enabled           INTEGER NOT NULL DEFAULT 1
                                             CHECK (portal_enabled IN (0, 1)),
                    portal_pin_hash          TEXT NOT NULL DEFAULT '',
                    integration_key_hash     TEXT NOT NULL DEFAULT '',
                    live_knowledge           TEXT NOT NULL DEFAULT '',
                    live_knowledge_updated_at TEXT NOT NULL DEFAULT '',
                    created_at               TEXT NOT NULL,
                    updated_at               TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key        TEXT PRIMARY KEY,
                    value      TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    username   TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_calls_started_at ON calls(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_calls_niche ON calls(niche);
                CREATE INDEX IF NOT EXISTS idx_calls_channel ON calls(channel);
                CREATE INDEX IF NOT EXISTS idx_leads_created_at ON leads(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_leads_niche ON leads(niche);
                CREATE INDEX IF NOT EXISTS idx_leads_webhook_status ON leads(webhook_status);
                CREATE INDEX IF NOT EXISTS idx_leads_call_id ON leads(call_id);
                CREATE INDEX IF NOT EXISTS idx_clients_active ON clients(is_active);
                """
            )
            # Migrate pre-source / pre-client_id / Phase 3A lead schemas without dropping data.
            cols = [row[1] for row in conn.execute("PRAGMA table_info(leads)").fetchall()]
            if "source" not in cols:
                conn.execute(
                    "ALTER TABLE leads ADD COLUMN source TEXT NOT NULL DEFAULT 'voice'"
                )
            if "client_id" not in cols:
                conn.execute("ALTER TABLE leads ADD COLUMN client_id TEXT")
            if "notes" not in cols:
                conn.execute(
                    "ALTER TABLE leads ADD COLUMN notes TEXT NOT NULL DEFAULT ''"
                )
            if "transcript" not in cols:
                conn.execute(
                    "ALTER TABLE leads ADD COLUMN transcript TEXT NOT NULL DEFAULT ''"
                )
            if "status" not in cols:
                conn.execute(
                    "ALTER TABLE leads ADD COLUMN status TEXT NOT NULL DEFAULT 'new'"
                )
                if "lead_status" in cols:
                    conn.execute(
                        """
                        UPDATE leads
                        SET status = CASE lead_status
                            WHEN 'converted' THEN 'booked'
                            WHEN 'contacted' THEN 'contacted'
                            ELSE 'new'
                        END
                        """
                    )
            if "score" not in cols:
                conn.execute(
                    "ALTER TABLE leads ADD COLUMN score TEXT NOT NULL DEFAULT 'warm'"
                )
            if "summary" not in cols:
                conn.execute(
                    "ALTER TABLE leads ADD COLUMN summary TEXT NOT NULL DEFAULT ''"
                )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_leads_client_id ON leads(client_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_leads_status ON leads(status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_leads_score ON leads(score)")
            # Idempotently migrate clients table for Phase 2A & Phase 3A columns.
            client_cols = [row[1] for row in conn.execute("PRAGMA table_info(clients)").fetchall()]
            if "monthly_voice_limit_mins" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN monthly_voice_limit_mins INTEGER NOT NULL DEFAULT 150"
                )
            if "voice_seconds_used" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN voice_seconds_used INTEGER NOT NULL DEFAULT 0"
                )
            if "usage_month" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN usage_month TEXT NOT NULL DEFAULT ''"
                )
            if "notify_phone" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN notify_phone TEXT NOT NULL DEFAULT ''"
                )
            if "quick_chips" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN quick_chips TEXT NOT NULL DEFAULT ''"
                )
            if "portal_enabled" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN portal_enabled INTEGER NOT NULL DEFAULT 1"
                )
            if "portal_pin_hash" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN portal_pin_hash TEXT NOT NULL DEFAULT ''"
                )
            # Phase 3C: per-client SSO integration key (salted hash) + live data sync.
            if "integration_key_hash" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN integration_key_hash TEXT NOT NULL DEFAULT ''"
                )
            if "live_knowledge" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN live_knowledge TEXT NOT NULL DEFAULT ''"
                )
            if "live_knowledge_updated_at" not in client_cols:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN live_knowledge_updated_at TEXT NOT NULL DEFAULT ''"
                )
            # Seed missing settings keys from .env/defaults without overwriting user edits.
            for key, val in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, val, now),
                )
            conn.commit()
        finally:
            conn.close()

    invalidate_client_origins_cache(db_path=target)
    return target


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------
def get_setting(key: str, default: str = "", *, db_path: Path | None = None) -> str:
    """Read a single raw setting value from SQLite."""
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if row is None or row["value"] is None:
            return default
        return str(row["value"])
    finally:
        conn.close()


def get_raw_settings(*, db_path: Path | None = None) -> dict[str, str]:
    """Internal helper returning all stored settings including raw secrets."""
    conn = _connect(db_path)
    try:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        data = {key: "" for key in SETTING_KEYS}
        for row in rows:
            data[str(row["key"])] = "" if row["value"] is None else str(row["value"])
        return data
    finally:
        conn.close()


def get_public_settings(*, db_path: Path | None = None) -> dict[str, Any]:
    """Return API-safe settings (never exposes raw ``webhook_secret``)."""
    raw = get_raw_settings(db_path=db_path)
    env_settings = get_settings()
    webhook_url = raw.get("webhook_url") or env_settings.crm_webhook_url or ""
    secret_value = raw.get("webhook_secret") or env_settings.crm_webhook_secret or ""
    return {
        "webhook_url": webhook_url,
        "secret_configured": bool(secret_value),
        "default_business_name": raw.get("default_business_name") or env_settings.business_name,
        "default_niche": raw.get("default_niche") or DEFAULT_NICHE_ID,
        "default_language": raw.get("default_language") or DEFAULT_LANGUAGE,
    }


def update_settings(
    updates: dict[str, str],
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Persist allowed settings keys and return the API-safe settings view."""
    now = utc_now_iso()
    filtered = {k: ("" if v is None else str(v)) for k, v in updates.items() if k in SETTING_KEYS}
    if filtered:
        with _WRITE_LOCK:
            conn = _connect(db_path)
            try:
                for key, value in filtered.items():
                    conn.execute(
                        """
                        INSERT INTO settings (key, value, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value = excluded.value,
                            updated_at = excluded.updated_at
                        """,
                        (key, value, now),
                    )
                conn.commit()
            finally:
                conn.close()
    return get_public_settings(db_path=db_path)


# ---------------------------------------------------------------------------
# Session helpers (auth)
# ---------------------------------------------------------------------------
def create_session(
    token_hash: str,
    username: str,
    expires_at: str,
    *,
    db_path: Path | None = None,
) -> None:
    """Persist a new login session (SHA-256 hash of the token)."""
    now = utc_now_iso()
    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            conn.execute(
                "INSERT INTO sessions (token_hash, username, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (token_hash, username, expires_at, now),
            )
            conn.commit()
        finally:
            conn.close()


def get_session(token_hash: str, *, db_path: Path | None = None) -> dict[str, Any] | None:
    """Return a live session row if the token hash exists and has not expired."""
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT token_hash, username, expires_at, created_at FROM sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        expires = _parse_iso(str(row["expires_at"]))
        if expires is None or expires <= _dt.datetime.now(_dt.timezone.utc):
            with _WRITE_LOCK:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                conn.commit()
            return None
        return dict(row)
    finally:
        conn.close()


def delete_session(token_hash: str, *, db_path: Path | None = None) -> None:
    """Delete a session row (logout / server-side invalidation)."""
    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
        finally:
            conn.close()


def purge_expired_sessions(*, db_path: Path | None = None) -> int:
    """Remove all expired session rows; returns the number purged."""
    now = utc_now_iso()
    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            cur = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Calls helpers
# ---------------------------------------------------------------------------
def _parse_transcript(raw_json: str | None) -> list[dict[str, Any]]:
    if not raw_json:
        return []
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, list):
            return parsed
    except (json.JSONDecodeError, TypeError):
        pass
    return []


def create_call(
    *,
    channel: str,
    niche: str,
    business_name: str,
    language: str,
    speaker: str | None = None,
    call_id: str | None = None,
    status: str = "active",
    transcript: list[dict[str, Any]] | None = None,
    started_at: str | None = None,
    db_path: Path | None = None,
) -> str:
    """Insert a new call row and return its ``id``."""
    if channel not in VALID_CHANNELS:
        raise ValueError(f"Invalid channel '{channel}'. Must be one of {sorted(VALID_CHANNELS)}.")
    if status not in VALID_CALL_STATUSES:
        raise ValueError(
            f"Invalid call status '{status}'. Must be one of {sorted(VALID_CALL_STATUSES)}."
        )

    cid = (call_id or "").strip() or str(uuid.uuid4())
    ts = started_at or utc_now_iso()
    initial_transcript = transcript if transcript is not None else []
    transcript_json = json.dumps(initial_transcript, ensure_ascii=False)

    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            conn.execute(
                """
                INSERT INTO calls (
                    id, channel, niche, business_name, language, speaker,
                    started_at, ended_at, duration_sec, transcript_json, lead_id, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?)
                """,
                (
                    cid,
                    channel,
                    niche,
                    business_name,
                    language,
                    speaker,
                    ts,
                    transcript_json,
                    status,
                ),
            )
            conn.commit()
        finally:
            conn.close()
    return cid


def call_exists(call_id: str, *, db_path: Path | None = None) -> bool:
    """Return True if a call row with ``call_id`` exists."""
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT 1 FROM calls WHERE id = ?", (call_id,)).fetchone()
        return row is not None
    finally:
        conn.close()


def append_call_message(
    call_id: str,
    role: str,
    text: str,
    *,
    ts: str | None = None,
    db_path: Path | None = None,
) -> None:
    """Append a ``{role, text, ts}`` entry to ``calls.transcript_json``."""
    cleaned = (text or "").strip()
    if not call_id or not cleaned:
        return
    entry = {"role": role, "text": cleaned, "ts": ts or utc_now_iso()}

    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            row = conn.execute(
                "SELECT transcript_json FROM calls WHERE id = ?",
                (call_id,),
            ).fetchone()
            if row is None:
                return
            transcript = _parse_transcript(row["transcript_json"])
            transcript.append(entry)
            conn.execute(
                "UPDATE calls SET transcript_json = ? WHERE id = ?",
                (json.dumps(transcript, ensure_ascii=False), call_id),
            )
            conn.commit()
        finally:
            conn.close()


def complete_call(
    call_id: str,
    *,
    status: str = "completed",
    ended_at: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Stamp ``ended_at``, compute ``duration_sec``, and update ``status``."""
    if status not in VALID_CALL_STATUSES:
        raise ValueError(
            f"Invalid call status '{status}'. Must be one of {sorted(VALID_CALL_STATUSES)}."
        )
    end_ts = ended_at or utc_now_iso()
    end_dt = _parse_iso(end_ts)

    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            row = conn.execute(
                "SELECT started_at, status FROM calls WHERE id = ?",
                (call_id,),
            ).fetchone()
            if row is None:
                return None

            start_dt = _parse_iso(row["started_at"])
            duration_sec: float | None = None
            if start_dt is not None and end_dt is not None:
                duration_sec = round(max(0.0, (end_dt - start_dt).total_seconds()), 2)

            final_status = "error" if (row["status"] == "error" and status == "completed") else status
            conn.execute(
                """
                UPDATE calls
                SET ended_at = ?, duration_sec = ?, status = ?
                WHERE id = ?
                """,
                (end_ts, duration_sec, final_status, call_id),
            )
            conn.commit()
        finally:
            conn.close()
    return get_call(call_id, db_path=db_path)


def link_call_lead(call_id: str, lead_id: str, *, db_path: Path | None = None) -> None:
    """Associate a captured lead with its originating call."""
    if not call_id or not lead_id:
        return
    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            conn.execute("UPDATE calls SET lead_id = ? WHERE id = ?", (lead_id, call_id))
            conn.commit()
        finally:
            conn.close()


def list_calls(
    *,
    niche: str | None = None,
    channel: str | None = None,
    search: str | None = None,
    limit: int = 50,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch recent calls (newest first) with optional filtering."""
    clauses: list[str] = []
    params: list[Any] = []

    if niche and niche.strip():
        clauses.append("niche = ?")
        params.append(niche.strip().lower())
    if channel and channel.strip():
        clauses.append("channel = ?")
        params.append(channel.strip().lower())
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(id LIKE ? OR business_name LIKE ? OR niche LIKE ? OR language LIKE ? OR transcript_json LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit or 50), 500))
    params.append(safe_limit)

    conn = _connect(db_path)
    try:
        rows = conn.execute(
            f"""
            SELECT id, channel, niche, business_name, language, speaker,
                   started_at, ended_at, duration_sec, transcript_json, lead_id, status
            FROM calls
            {where}
            ORDER BY started_at DESC, rowid DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
    finally:
        conn.close()

    results: list[dict[str, Any]] = []
    for row in rows:
        transcript = _parse_transcript(row["transcript_json"])
        preview = ""
        if transcript:
            preview = str(transcript[-1].get("text", ""))[:120]
        results.append(
            {
                "id": row["id"],
                "channel": row["channel"],
                "niche": row["niche"],
                "business_name": row["business_name"],
                "language": row["language"],
                "speaker": row["speaker"],
                "started_at": row["started_at"],
                "ended_at": row["ended_at"],
                "duration_sec": row["duration_sec"],
                "lead_id": row["lead_id"],
                "status": row["status"],
                "message_count": len(transcript),
                "preview": preview,
            }
        )
    return results


def get_call(call_id: str, *, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch full call details including parsed transcript and linked lead."""
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT id, channel, niche, business_name, language, speaker,
                   started_at, ended_at, duration_sec, transcript_json, lead_id, status
            FROM calls
            WHERE id = ?
            """,
            (call_id,),
        ).fetchone()
        if row is None:
            return None

        lead_row = None
        if row["lead_id"]:
            lead_row = conn.execute(
                "SELECT * FROM leads WHERE id = ?",
                (row["lead_id"],),
            ).fetchone()
        if lead_row is None:
            lead_row = conn.execute(
                "SELECT * FROM leads WHERE call_id = ? ORDER BY created_at DESC LIMIT 1",
                (call_id,),
            ).fetchone()
    finally:
        conn.close()

    return {
        "id": row["id"],
        "channel": row["channel"],
        "niche": row["niche"],
        "business_name": row["business_name"],
        "language": row["language"],
        "speaker": row["speaker"],
        "started_at": row["started_at"],
        "ended_at": row["ended_at"],
        "duration_sec": row["duration_sec"],
        "transcript": _parse_transcript(row["transcript_json"]),
        "lead_id": row["lead_id"],
        "status": row["status"],
        "lead": dict(lead_row) if lead_row is not None else None,
    }


# ---------------------------------------------------------------------------
# Leads helpers
# ---------------------------------------------------------------------------
def get_call_transcript_text(
    call_id: str | None,
    *,
    max_chars: int = 4000,
    db_path: Path | None = None,
) -> str:
    """Return a compact plain-text transcript for ``call_id`` (or ``""``)."""
    if not call_id:
        return ""
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT transcript_json FROM calls WHERE id = ?",
            (call_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return ""
    lines: list[str] = []
    for entry in _parse_transcript(row["transcript_json"]):
        if not isinstance(entry, dict):
            continue
        txt = str(entry.get("text") or "").strip()
        if not txt:
            continue
        role = str(entry.get("role") or "user").strip().lower()
        label = "Assistant" if role in {"assistant", "model"} else ("System" if role == "system" else "Customer")
        lines.append(f"{label}: {txt}")
    return "\n".join(lines)[:max_chars]


def save_lead(
    *,
    call_id: str | None,
    niche: str,
    business_name: str,
    language: str,
    name: str = "",
    phone: str = "",
    requirement: str = "",
    preferred_slot: str = "",
    notes: str = "",
    transcript: str = "",
    status: str = "new",
    score: str = "warm",
    summary: str = "",
    lead_status: str = "new",
    webhook_status: str = "not_configured",
    source: str = "voice",
    client_id: str | None = None,
    lead_id: str | None = None,
    created_at: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Insert a lead row and link it to ``calls.lead_id`` when ``call_id`` is set."""
    if lead_status not in VALID_LEAD_STATUSES:
        raise ValueError(
            f"Invalid lead_status '{lead_status}'. Must be one of {sorted(VALID_LEAD_STATUSES)}."
        )
    norm_status = (status or "new").strip().lower()
    if norm_status not in VALID_LEAD_PIPELINE_STATUSES:
        raise ValueError(
            f"Invalid status '{status}'. Must be one of {sorted(VALID_LEAD_PIPELINE_STATUSES)}."
        )
    norm_score = (score or "warm").strip().lower()
    if norm_score not in VALID_LEAD_SCORES:
        raise ValueError(
            f"Invalid score '{score}'. Must be one of {sorted(VALID_LEAD_SCORES)}."
        )
    if webhook_status not in VALID_WEBHOOK_STATUSES:
        raise ValueError(
            f"Invalid webhook_status '{webhook_status}'. "
            f"Must be one of {sorted(VALID_WEBHOOK_STATUSES)}."
        )

    lid = (lead_id or "").strip() or str(uuid.uuid4())
    ts = created_at or utc_now_iso()
    norm_client_id = (client_id or "").strip().lower() or None
    record = {
        "id": lid,
        "call_id": call_id,
        "niche": (niche or "").strip().lower() or DEFAULT_NICHE_ID,
        "business_name": (business_name or "").strip(),
        "language": (language or "").strip() or DEFAULT_LANGUAGE,
        "name": (name or "").strip(),
        "phone": (phone or "").strip(),
        "requirement": (requirement or "").strip(),
        "preferred_slot": (preferred_slot or "").strip(),
        "notes": (notes or "").strip(),
        "transcript": (transcript or "").strip(),
        "source": (source or "voice").strip() or "voice",
        "client_id": norm_client_id,
        "status": norm_status,
        "score": norm_score,
        "summary": (summary or "").strip(),
        "lead_status": lead_status,
        "webhook_status": webhook_status,
        "webhook_http_code": None,
        "webhook_response": None,
        "created_at": ts,
    }

    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            conn.execute(
                """
                INSERT INTO leads (
                    id, call_id, niche, business_name, language,
                    name, phone, requirement, preferred_slot, notes, transcript,
                    source, client_id, status, score, summary,
                    lead_status, webhook_status, webhook_http_code, webhook_response,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
                """,
                (
                    record["id"],
                    record["call_id"],
                    record["niche"],
                    record["business_name"],
                    record["language"],
                    record["name"],
                    record["phone"],
                    record["requirement"],
                    record["preferred_slot"],
                    record["notes"],
                    record["transcript"],
                    record["source"],
                    record["client_id"],
                    record["status"],
                    record["score"],
                    record["summary"],
                    record["lead_status"],
                    record["webhook_status"],
                    record["created_at"],
                ),
            )
            if call_id:
                conn.execute(
                    "UPDATE calls SET lead_id = ? WHERE id = ?",
                    (lid, call_id),
                )
            conn.commit()
        finally:
            conn.close()

    return record


def get_lead(lead_id: str, *, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch a single lead by id."""
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT * FROM leads WHERE id = ?", (lead_id,)).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def list_leads(
    *,
    niche: str | None = None,
    webhook_status: str | None = None,
    source: str | None = None,
    client_id: str | None = None,
    search: str | None = None,
    limit: int = 100,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch filtered leads (newest first)."""
    clauses: list[str] = []
    params: list[Any] = []

    if niche and niche.strip():
        clauses.append("niche = ?")
        params.append(niche.strip().lower())
    if webhook_status and webhook_status.strip():
        clauses.append("webhook_status = ?")
        params.append(webhook_status.strip().lower())
    if source and source.strip():
        clauses.append("source = ?")
        params.append(source.strip().lower())
    if client_id and client_id.strip():
        clauses.append("client_id = ?")
        params.append(client_id.strip().lower())
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(id LIKE ? OR name LIKE ? OR phone LIKE ? OR requirement LIKE ? "
            "OR notes LIKE ? OR business_name LIKE ? OR preferred_slot LIKE ?)"
        )
        params.extend([like, like, like, like, like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit or 100), 1000))
    params.append(safe_limit)

    conn = _connect(db_path)
    try:
        rows = conn.execute(
            f"""
            SELECT * FROM leads
            {where}
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_all_leads(*, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Fetch all leads (newest first) for CSV export."""
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM leads ORDER BY created_at DESC, rowid DESC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def update_lead_status(
    lead_id: str,
    lead_status: str,
    *,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Update ``lead_status`` (``new`` / ``contacted`` / ``converted``)."""
    status = (lead_status or "").strip().lower()
    if status not in VALID_LEAD_STATUSES:
        raise ValueError(
            f"Invalid lead_status '{lead_status}'. Must be one of {sorted(VALID_LEAD_STATUSES)}."
        )
    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            cur = conn.execute(
                "UPDATE leads SET lead_status = ? WHERE id = ?",
                (status, lead_id),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        finally:
            conn.close()
    return get_lead(lead_id, db_path=db_path)


_LEAD_UPDATABLE_FIELDS = frozenset(
    {"status", "lead_status", "score", "notes", "summary", "transcript"}
)


def update_lead(
    lead_id: str,
    updates: dict[str, Any],
    *,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Partially update allowed lead fields and return the updated row."""
    filtered: dict[str, Any] = {}
    for key, val in updates.items():
        if key not in _LEAD_UPDATABLE_FIELDS:
            continue
        if key == "status":
            s = str(val or "").strip().lower()
            if s not in VALID_LEAD_PIPELINE_STATUSES:
                raise ValueError(
                    f"Invalid status '{val}'. Must be one of {sorted(VALID_LEAD_PIPELINE_STATUSES)}."
                )
            filtered[key] = s
        elif key == "lead_status":
            ls = str(val or "").strip().lower()
            if ls not in VALID_LEAD_STATUSES:
                raise ValueError(
                    f"Invalid lead_status '{val}'. Must be one of {sorted(VALID_LEAD_STATUSES)}."
                )
            filtered[key] = ls
        elif key == "score":
            sc = str(val or "").strip().lower()
            if sc not in VALID_LEAD_SCORES:
                raise ValueError(
                    f"Invalid score '{val}'. Must be one of {sorted(VALID_LEAD_SCORES)}."
                )
            filtered[key] = sc
        else:
            filtered[key] = "" if val is None else str(val).strip()

    if not filtered:
        return get_lead(lead_id, db_path=db_path)

    assignments = ", ".join(f"{col} = ?" for col in filtered)
    params = list(filtered.values()) + [lead_id]
    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            cur = conn.execute(
                f"UPDATE leads SET {assignments} WHERE id = ?",
                params,
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        finally:
            conn.close()
    return get_lead(lead_id, db_path=db_path)


def get_client_portal_kpis(
    client_slug: str,
    *,
    db_path: Path | None = None,
) -> dict[str, int]:
    """Compute exact lead KPI counts strictly scoped to ``client_slug``."""
    norm = (client_slug or "").strip().lower()
    if not norm:
        return {"total": 0, "hot": 0, "new": 0, "booked": 0}
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN score = 'hot' THEN 1 ELSE 0 END), 0) AS hot,
                COALESCE(SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END), 0) AS new_count,
                COALESCE(SUM(CASE WHEN status = 'booked' THEN 1 ELSE 0 END), 0) AS booked
            FROM leads
            WHERE client_id = ?
            """,
            (norm,),
        ).fetchone()
    finally:
        conn.close()
    return {
        "total": int(row["total"] or 0),
        "hot": int(row["hot"] or 0),
        "new": int(row["new_count"] or 0),
        "booked": int(row["booked"] or 0),
    }


def update_lead_webhook(
    lead_id: str,
    *,
    webhook_status: str,
    webhook_http_code: int | None = None,
    webhook_response: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Persist CRM webhook delivery outcome back onto the lead row."""
    status = (webhook_status or "").strip().lower()
    if status not in VALID_WEBHOOK_STATUSES:
        raise ValueError(
            f"Invalid webhook_status '{webhook_status}'. "
            f"Must be one of {sorted(VALID_WEBHOOK_STATUSES)}."
        )
    snippet = None if webhook_response is None else str(webhook_response).strip()[:500]
    with _WRITE_LOCK:
        conn = _connect(db_path)
        try:
            cur = conn.execute(
                """
                UPDATE leads
                SET webhook_status = ?,
                    webhook_http_code = ?,
                    webhook_response = ?
                WHERE id = ?
                """,
                (status, webhook_http_code, snippet, lead_id),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        finally:
            conn.close()
    return get_lead(lead_id, db_path=db_path)


# ---------------------------------------------------------------------------
# Clients helpers (Multi-Client 1-Click Onboarding)
# ---------------------------------------------------------------------------
_CLIENT_UPDATABLE_FIELDS = frozenset(
    {
        "business_name",
        "niche",
        "allowed_origins",
        "system_prompt",
        "brand_color",
        "default_language",
        "max_seconds",
        "mode",
        "webhook_url",
        "is_active",
        "monthly_voice_limit_mins",
        "voice_seconds_used",
        "usage_month",
        "notify_phone",
        "quick_chips",
        "portal_enabled",
    }
)


def _normalize_client_row(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    pin_hash = str(data.pop("portal_pin_hash", "") or "")
    data["max_seconds"] = int(data.get("max_seconds") or 60)
    data["is_active"] = 1 if data.get("is_active") else 0
    raw_limit = data.get("monthly_voice_limit_mins")
    data["monthly_voice_limit_mins"] = 150 if raw_limit is None else max(0, int(raw_limit))
    data["voice_seconds_used"] = max(0, int(data.get("voice_seconds_used") or 0))
    data["usage_month"] = str(data.get("usage_month") or "")
    data["notify_phone"] = str(data.get("notify_phone") or "")
    data["quick_chips"] = str(data.get("quick_chips") or "")
    raw_portal_enabled = data.get("portal_enabled")
    data["portal_enabled"] = 1 if (raw_portal_enabled is None or raw_portal_enabled) else 0
    data["has_portal_pin"] = bool(pin_hash)
    # Phase 3C: SSO integration key (salted hash, never exposed) + live data sync.
    key_hash = str(data.get("integration_key_hash", "") or "")
    data["integration_key_hash"] = key_hash
    data["has_integration_key"] = bool(key_hash)
    data["live_knowledge"] = str(data.get("live_knowledge", "") or "")
    data["live_knowledge_updated_at"] = str(data.get("live_knowledge_updated_at", "") or "")
    if "lead_count" in data:
        data["lead_count"] = int(data.get("lead_count") or 0)
    return data


def client_slug_exists(slug: str, *, db_path: Path | None = None) -> bool:
    """Return True if a client with ``slug`` already exists."""
    norm = (slug or "").strip().lower()
    if not norm:
        return False
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT 1 FROM clients WHERE slug = ?", (norm,)).fetchone()
        return row is not None
    finally:
        conn.close()


def create_client(
    *,
    slug: str,
    business_name: str,
    niche: str = "dental_clinic",
    allowed_origins: str = "",
    system_prompt: str = "",
    brand_color: str = "#6366f1",
    default_language: str = "hi-IN",
    max_seconds: int = 60,
    mode: str = "both",
    webhook_url: str = "",
    is_active: int = 1,
    monthly_voice_limit_mins: int = 150,
    voice_seconds_used: int = 0,
    usage_month: str | None = None,
    notify_phone: str = "",
    quick_chips: str = "",
    portal_enabled: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Insert a new client row and invalidate the cached active origin list."""
    norm_mode = (mode or "both").strip().lower()
    if norm_mode not in VALID_CLIENT_MODES:
        raise ValueError(f"Invalid mode '{mode}'. Must be one of {sorted(VALID_CLIENT_MODES)}.")
    limit_mins = int(monthly_voice_limit_mins)
    if limit_mins < 0:
        raise ValueError("monthly_voice_limit_mins must be >= 0 (0 means unlimited).")
    used_secs = max(0, int(voice_seconds_used))
    month_val = current_usage_month() if usage_month is None else str(usage_month).strip()
    norm_slug = (slug or "").strip().lower()
    active_val = 1 if is_active else 0
    portal_val = 1 if portal_enabled else 0
    now = utc_now_iso()
    target = Path(db_path) if db_path is not None else DB_PATH

    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            conn.execute(
                """
                INSERT INTO clients (
                    slug, business_name, niche, allowed_origins, system_prompt,
                    brand_color, default_language, max_seconds, mode,
                    webhook_url, is_active, monthly_voice_limit_mins,
                    voice_seconds_used, usage_month, notify_phone,
                    quick_chips, portal_enabled, portal_pin_hash,
                    integration_key_hash, live_knowledge, live_knowledge_updated_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '', ?, ?)
                """,
                (
                    norm_slug,
                    business_name.strip(),
                    (niche or "dental_clinic").strip().lower(),
                    (allowed_origins or "").strip(),
                    system_prompt or "",
                    (brand_color or "#6366f1").strip().lower(),
                    (default_language or DEFAULT_LANGUAGE).strip(),
                    int(max_seconds),
                    norm_mode,
                    (webhook_url or "").strip(),
                    active_val,
                    limit_mins,
                    used_secs,
                    month_val,
                    (notify_phone or "").strip(),
                    (quick_chips or "").strip(),
                    portal_val,
                    now,
                    now,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    invalidate_client_origins_cache(db_path=target)
    created = get_client(norm_slug, db_path=target)
    assert created is not None
    return created


def set_client_portal_pin_hash(
    slug: str,
    pin_hash: str,
    *,
    db_path: Path | None = None,
) -> bool:
    """Persist only the salted hash of a client's 6-digit portal PIN."""
    norm = (slug or "").strip().lower()
    if not norm:
        return False
    target = Path(db_path) if db_path is not None else DB_PATH
    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            cur = conn.execute(
                "UPDATE clients SET portal_pin_hash = ?, updated_at = ? WHERE slug = ?",
                (str(pin_hash or ""), utc_now_iso(), norm),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def get_client_portal_pin_hash(
    slug: str,
    *,
    db_path: Path | None = None,
) -> str:
    """Internal helper returning a client's stored ``portal_pin_hash`` (never expose via API)."""
    norm = (slug or "").strip().lower()
    if not norm:
        return ""
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT portal_pin_hash FROM clients WHERE slug = ?",
            (norm,),
        ).fetchone()
        if row is None or not row["portal_pin_hash"]:
            return ""
        return str(row["portal_pin_hash"])
    finally:
        conn.close()


def set_client_integration_key_hash(
    slug: str,
    key_hash: str,
    *,
    db_path: Path | None = None,
) -> bool:
    """Persist ONLY the salted hash of a client's SSO integration key (never plaintext)."""
    norm = (slug or "").strip().lower()
    if not norm:
        return False
    target = Path(db_path) if db_path is not None else DB_PATH
    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            cur = conn.execute(
                "UPDATE clients SET integration_key_hash = ?, updated_at = ? WHERE slug = ?",
                (str(key_hash or ""), utc_now_iso(), norm),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def get_client_integration_key_hash(
    slug: str,
    *,
    db_path: Path | None = None,
) -> str:
    """Internal helper: return a client's stored ``integration_key_hash`` (never expose via API)."""
    norm = (slug or "").strip().lower()
    if not norm:
        return ""
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT integration_key_hash FROM clients WHERE slug = ?",
            (norm,),
        ).fetchone()
        if row is None or not row["integration_key_hash"]:
            return ""
        return str(row["integration_key_hash"])
    finally:
        conn.close()


def set_client_live_knowledge(
    slug: str,
    live_knowledge: str,
    *,
    updated_at: str,
    db_path: Path | None = None,
) -> bool:
    """Store a client's formatted live business data + current ISO timestamp.

    This never touches the client's base ``system_prompt``.
    """
    norm = (slug or "").strip().lower()
    if not norm:
        return False
    target = Path(db_path) if db_path is not None else DB_PATH
    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            cur = conn.execute(
                """
                UPDATE clients
                SET live_knowledge = ?, live_knowledge_updated_at = ?, updated_at = ?
                WHERE slug = ?
                """,
                (str(live_knowledge or ""), str(updated_at or ""), utc_now_iso(), norm),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def get_client(slug: str | None, *, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch a single client record by slug (case-insensitive), with lead_count.

    Automatically resets ``voice_seconds_used`` to ``0`` and rolls
    ``usage_month`` forward when the stored month differs from the current UTC
    ``YYYY-MM``.
    """
    norm = (slug or "").strip().lower()
    if not norm:
        return None
    target = Path(db_path) if db_path is not None else DB_PATH
    conn = _connect(target)
    try:
        row = conn.execute(
            """
            SELECT c.*,
                   COALESCE((SELECT COUNT(*) FROM leads l WHERE l.client_id = c.slug), 0) AS lead_count
            FROM clients c
            WHERE c.slug = ?
            """,
            (norm,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None

    data = _normalize_client_row(row)
    cur_month = current_usage_month()
    if data["usage_month"] != cur_month:
        with _WRITE_LOCK:
            wconn = _connect(target)
            try:
                cur = wconn.execute(
                    """
                    UPDATE clients
                    SET voice_seconds_used = 0, usage_month = ?, updated_at = ?
                    WHERE slug = ? AND usage_month != ?
                    """,
                    (cur_month, utc_now_iso(), norm, cur_month),
                )
                wconn.commit()
                if cur.rowcount > 0:
                    data["voice_seconds_used"] = 0
                    data["usage_month"] = cur_month
                else:
                    fresh = wconn.execute(
                        """
                        SELECT c.*,
                               COALESCE((SELECT COUNT(*) FROM leads l WHERE l.client_id = c.slug), 0) AS lead_count
                        FROM clients c
                        WHERE c.slug = ?
                        """,
                        (norm,),
                    ).fetchone()
                    if fresh is not None:
                        data = _normalize_client_row(fresh)
            finally:
                wconn.close()
    return data


def list_clients(*, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Return all clients (newest first) with per-client ``lead_count``.

    Automatically rolls over any client whose ``usage_month`` differs from the
    current UTC ``YYYY-MM``.
    """
    target = Path(db_path) if db_path is not None else DB_PATH
    conn = _connect(target)
    try:
        rows = conn.execute(
            """
            SELECT c.*,
                   COALESCE(lc.cnt, 0) AS lead_count
            FROM clients c
            LEFT JOIN (
                SELECT client_id, COUNT(*) AS cnt
                FROM leads
                WHERE client_id IS NOT NULL AND client_id != ''
                GROUP BY client_id
            ) lc ON lc.client_id = c.slug
            ORDER BY c.created_at DESC, c.rowid DESC
            """
        ).fetchall()
    finally:
        conn.close()

    cur_month = current_usage_month()
    results = [_normalize_client_row(r) for r in rows]
    stale_slugs = [c["slug"] for c in results if c["usage_month"] != cur_month]
    if stale_slugs:
        now = utc_now_iso()
        with _WRITE_LOCK:
            wconn = _connect(target)
            try:
                for slug_val in stale_slugs:
                    wconn.execute(
                        """
                        UPDATE clients
                        SET voice_seconds_used = 0, usage_month = ?, updated_at = ?
                        WHERE slug = ? AND usage_month != ?
                        """,
                        (cur_month, now, slug_val, cur_month),
                    )
                wconn.commit()
                fresh_rows = wconn.execute(
                    """
                    SELECT c.*,
                           COALESCE(lc.cnt, 0) AS lead_count
                    FROM clients c
                    LEFT JOIN (
                        SELECT client_id, COUNT(*) AS cnt
                        FROM leads
                        WHERE client_id IS NOT NULL AND client_id != ''
                        GROUP BY client_id
                    ) lc ON lc.client_id = c.slug
                    ORDER BY c.created_at DESC, c.rowid DESC
                    """
                ).fetchall()
                results = [_normalize_client_row(r) for r in fresh_rows]
            finally:
                wconn.close()
    return results


def increment_client_voice_seconds(
    slug: str,
    seconds: int | float,
    *,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Atomically increment a client's monthly ``voice_seconds_used``.

    If ``usage_month`` differs from the current UTC ``YYYY-MM``, resets usage
    to ``0`` before applying the increment so month rollovers never lose seconds
    from a call that finishes in the new month.
    """
    norm = (slug or "").strip().lower()
    if not norm:
        return None
    try:
        raw_sec = float(seconds)
    except (TypeError, ValueError):
        raw_sec = 0.0
    delta = math.ceil(raw_sec) if math.isfinite(raw_sec) and raw_sec > 0 else 0
    cur_month = current_usage_month()
    now = utc_now_iso()
    target = Path(db_path) if db_path is not None else DB_PATH

    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            cur = conn.execute(
                """
                UPDATE clients
                SET voice_seconds_used = CASE
                        WHEN usage_month = ? THEN COALESCE(voice_seconds_used, 0) + ?
                        ELSE ?
                    END,
                    usage_month = ?,
                    updated_at = ?
                WHERE slug = ?
                """,
                (cur_month, delta, delta, cur_month, now, norm),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        finally:
            conn.close()

    return get_client(norm, db_path=target)


def update_client(
    slug: str,
    updates: dict[str, Any],
    *,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Partially update an existing client and invalidate the origin cache."""
    norm = (slug or "").strip().lower()
    if not norm:
        return None
    filtered: dict[str, Any] = {}
    for key, val in updates.items():
        if key not in _CLIENT_UPDATABLE_FIELDS:
            continue
        if key == "mode":
            m = str(val or "").strip().lower()
            if m not in VALID_CLIENT_MODES:
                raise ValueError(f"Invalid mode '{val}'. Must be one of {sorted(VALID_CLIENT_MODES)}.")
            filtered[key] = m
        elif key in {"is_active", "portal_enabled"}:
            filtered[key] = 1 if val else 0
        elif key == "max_seconds":
            filtered[key] = int(val)
        elif key == "monthly_voice_limit_mins":
            lim = int(val)
            if lim < 0:
                raise ValueError("monthly_voice_limit_mins must be >= 0 (0 means unlimited).")
            filtered[key] = lim
        elif key == "voice_seconds_used":
            filtered[key] = max(0, int(val))
        elif key in {"niche", "brand_color"}:
            filtered[key] = str(val or "").strip().lower()
        elif key == "system_prompt":
            filtered[key] = "" if val is None else str(val)
        else:
            filtered[key] = "" if val is None else str(val).strip()

    target = Path(db_path) if db_path is not None else DB_PATH
    if not filtered:
        return get_client(norm, db_path=target)

    filtered["updated_at"] = utc_now_iso()
    assignments = ", ".join(f"{col} = ?" for col in filtered)
    params = list(filtered.values()) + [norm]

    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            cur = conn.execute(
                f"UPDATE clients SET {assignments} WHERE slug = ?",
                params,
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        finally:
            conn.close()

    invalidate_client_origins_cache(db_path=target)
    return get_client(norm, db_path=target)


def delete_client(slug: str, *, db_path: Path | None = None) -> bool:
    """Delete a client row by slug and invalidate the origin cache."""
    norm = (slug or "").strip().lower()
    if not norm:
        return False
    target = Path(db_path) if db_path is not None else DB_PATH
    with _WRITE_LOCK:
        conn = _connect(target)
        try:
            cur = conn.execute("DELETE FROM clients WHERE slug = ?", (norm,))
            conn.commit()
            deleted = cur.rowcount > 0
        finally:
            conn.close()
    if deleted:
        invalidate_client_origins_cache(db_path=target)
    return deleted


def get_active_client_origins(*, db_path: Path | None = None) -> list[str]:
    """Return cached comma-split origins from all active clients (``is_active=1``).

    Cache is invalidated immediately on client create/update/delete or
    :func:`init_db`.
    """
    target = Path(db_path) if db_path is not None else DB_PATH
    cache_key = str(target.resolve())
    with _ORIGINS_CACHE_LOCK:
        cached = _ACTIVE_CLIENT_ORIGINS_CACHE.get(cache_key)
        if cached is not None:
            return list(cached)

    origins: list[str] = []
    seen: set[str] = set()
    try:
        conn = _connect(target)
        try:
            rows = conn.execute(
                "SELECT allowed_origins FROM clients WHERE is_active = 1 AND allowed_origins != ''"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.OperationalError:
        # Table may not exist yet before init_db runs (fail closed with empty list).
        return []

    for row in rows:
        raw = str(row["allowed_origins"] or "")
        for part in raw.split(","):
            origin = part.strip().rstrip("/").lower()
            if origin and origin != "*" and origin not in seen:
                seen.add(origin)
                origins.append(origin)

    with _ORIGINS_CACHE_LOCK:
        _ACTIVE_CLIENT_ORIGINS_CACHE[cache_key] = tuple(origins)
    return origins


# ---------------------------------------------------------------------------
# Dashboard KPIs
# ---------------------------------------------------------------------------
def get_dashboard_stats(*, db_path: Path | None = None) -> dict[str, Any]:
    """Compute aggregate KPIs and niche-wise breakdown from SQLite."""
    conn = _connect(db_path)
    try:
        call_agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_calls,
                COALESCE(SUM(CASE WHEN channel = 'voice' THEN 1 ELSE 0 END), 0) AS voice_calls,
                COALESCE(SUM(CASE WHEN channel = 'text' THEN 1 ELSE 0 END), 0) AS text_calls,
                AVG(duration_sec) AS avg_duration_sec
            FROM calls
            """
        ).fetchone()

        lead_agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_leads,
                COALESCE(SUM(CASE WHEN lead_status = 'new' THEN 1 ELSE 0 END), 0) AS new_leads,
                COALESCE(SUM(CASE WHEN lead_status = 'contacted' THEN 1 ELSE 0 END), 0) AS contacted_leads,
                COALESCE(SUM(CASE WHEN lead_status = 'converted' THEN 1 ELSE 0 END), 0) AS converted_leads,
                COALESCE(SUM(CASE WHEN webhook_status = 'sent' THEN 1 ELSE 0 END), 0) AS webhook_sent,
                COALESCE(SUM(CASE WHEN webhook_status = 'failed' THEN 1 ELSE 0 END), 0) AS webhook_failed,
                COALESCE(SUM(CASE WHEN webhook_status = 'pending' THEN 1 ELSE 0 END), 0) AS webhook_pending,
                COALESCE(SUM(CASE WHEN webhook_status = 'not_configured' THEN 1 ELSE 0 END), 0) AS webhook_not_configured
            FROM leads
            """
        ).fetchone()

        niche_calls_rows = conn.execute(
            """
            SELECT
                niche,
                COUNT(*) AS total_calls,
                COALESCE(SUM(CASE WHEN channel = 'voice' THEN 1 ELSE 0 END), 0) AS voice_calls,
                COALESCE(SUM(CASE WHEN channel = 'text' THEN 1 ELSE 0 END), 0) AS text_calls,
                AVG(duration_sec) AS avg_duration_sec
            FROM calls
            GROUP BY niche
            """
        ).fetchall()

        niche_leads_rows = conn.execute(
            """
            SELECT
                niche,
                COUNT(*) AS total_leads,
                COALESCE(SUM(CASE WHEN lead_status = 'converted' THEN 1 ELSE 0 END), 0) AS converted_leads,
                COALESCE(SUM(CASE WHEN webhook_status = 'sent' THEN 1 ELSE 0 END), 0) AS webhook_sent,
                COALESCE(SUM(CASE WHEN webhook_status = 'failed' THEN 1 ELSE 0 END), 0) AS webhook_failed
            FROM leads
            GROUP BY niche
            """
        ).fetchall()
    finally:
        conn.close()

    total_calls = int(call_agg["total_calls"] or 0)
    voice_calls = int(call_agg["voice_calls"] or 0)
    text_calls = int(call_agg["text_calls"] or 0)
    avg_call_duration_sec = round(float(call_agg["avg_duration_sec"] or 0.0), 2)

    total_leads = int(lead_agg["total_leads"] or 0)
    new_leads = int(lead_agg["new_leads"] or 0)
    contacted_leads = int(lead_agg["contacted_leads"] or 0)
    converted_leads = int(lead_agg["converted_leads"] or 0)
    webhook_sent = int(lead_agg["webhook_sent"] or 0)
    webhook_failed = int(lead_agg["webhook_failed"] or 0)
    webhook_pending = int(lead_agg["webhook_pending"] or 0)
    webhook_not_configured = int(lead_agg["webhook_not_configured"] or 0)

    conversion_rate_pct = round((total_leads / total_calls) * 100.0, 2) if total_calls > 0 else 0.0
    lead_conversion_rate_pct = (
        round((converted_leads / total_leads) * 100.0, 2) if total_leads > 0 else 0.0
    )

    niche_map: dict[str, dict[str, Any]] = {}
    for row in niche_calls_rows:
        niche_id = str(row["niche"])
        niche_map[niche_id] = {
            "niche": niche_id,
            "total_calls": int(row["total_calls"] or 0),
            "voice_calls": int(row["voice_calls"] or 0),
            "text_calls": int(row["text_calls"] or 0),
            "total_leads": 0,
            "converted_leads": 0,
            "conversion_rate_pct": 0.0,
            "webhook_sent": 0,
            "webhook_failed": 0,
            "avg_call_duration_sec": round(float(row["avg_duration_sec"] or 0.0), 2),
        }
    for row in niche_leads_rows:
        niche_id = str(row["niche"])
        entry = niche_map.setdefault(
            niche_id,
            {
                "niche": niche_id,
                "total_calls": 0,
                "voice_calls": 0,
                "text_calls": 0,
                "total_leads": 0,
                "converted_leads": 0,
                "conversion_rate_pct": 0.0,
                "webhook_sent": 0,
                "webhook_failed": 0,
                "avg_call_duration_sec": 0.0,
            },
        )
        entry["total_leads"] = int(row["total_leads"] or 0)
        entry["converted_leads"] = int(row["converted_leads"] or 0)
        entry["webhook_sent"] = int(row["webhook_sent"] or 0)
        entry["webhook_failed"] = int(row["webhook_failed"] or 0)

    by_niche: list[dict[str, Any]] = []
    for entry in niche_map.values():
        c = entry["total_calls"]
        entry["conversion_rate_pct"] = round((entry["total_leads"] / c) * 100.0, 2) if c > 0 else 0.0
        by_niche.append(entry)
    by_niche.sort(key=lambda item: (-item["total_calls"], -item["total_leads"], item["niche"]))

    return {
        "total_calls": total_calls,
        "voice_calls": voice_calls,
        "text_calls": text_calls,
        "total_leads": total_leads,
        "converted_leads": converted_leads,
        "conversion_rate_pct": conversion_rate_pct,
        "lead_conversion_rate_pct": lead_conversion_rate_pct,
        "lead_status_counts": {
            "new": new_leads,
            "contacted": contacted_leads,
            "converted": converted_leads,
        },
        "webhook_sent": webhook_sent,
        "webhook_failed": webhook_failed,
        "webhook_pending": webhook_pending,
        "webhook_not_configured": webhook_not_configured,
        "avg_call_duration_sec": avg_call_duration_sec,
        "by_niche": by_niche,
    }


__all__ = [
    "DB_PATH",
    "SETTING_KEYS",
    "VALID_CALL_STATUSES",
    "VALID_CHANNELS",
    "VALID_CLIENT_MODES",
    "VALID_LEAD_PIPELINE_STATUSES",
    "VALID_LEAD_SCORES",
    "VALID_LEAD_STATUSES",
    "VALID_WEBHOOK_STATUSES",
    "append_call_message",
    "call_exists",
    "client_slug_exists",
    "complete_call",
    "create_call",
    "create_client",
    "create_session",
    "current_usage_month",
    "delete_client",
    "delete_session",
    "get_active_client_origins",
    "get_call",
    "get_call_transcript_text",
    "get_client",
    "get_client_portal_kpis",
    "get_client_portal_pin_hash",
    "get_dashboard_stats",
    "get_lead",
    "get_public_settings",
    "get_raw_settings",
    "get_session",
    "get_setting",
    "increment_client_voice_seconds",
    "init_db",
    "invalidate_client_origins_cache",
    "link_call_lead",
    "list_all_leads",
    "list_calls",
    "list_clients",
    "list_leads",
    "purge_expired_sessions",
    "save_lead",
    "set_client_portal_pin_hash",
    "update_client",
    "update_lead",
    "update_lead_status",
    "update_lead_webhook",
    "update_settings",
    "utc_now_iso",
]
