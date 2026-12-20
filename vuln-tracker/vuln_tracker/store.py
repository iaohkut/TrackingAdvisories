"""SQLite store for what does not belong in the targets' files: API tokens, notes, audit events.

Findings data itself stays in the targets (findings.json, .md, report/), which remain the
single source of truth shared with the vuln-* skills.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

SCOPES = ("read", "write")
TOKEN_PREFIX = "vt_"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    token_hash  TEXT NOT NULL UNIQUE,
    scopes      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at  TEXT
);
CREATE TABLE IF NOT EXISTS notes (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    project     TEXT NOT NULL,      -- absolute path of the target
    finding_id  TEXT NOT NULL,
    text        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS notes_finding ON notes (project, finding_id);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    project     TEXT NOT NULL,
    finding_id  TEXT,
    action      TEXT NOT NULL,
    detail      TEXT NOT NULL       -- JSON
);
CREATE INDEX IF NOT EXISTS events_finding ON events (project, finding_id);
CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY,
    created_at  TEXT NOT NULL,
    actor       TEXT NOT NULL,
    project     TEXT NOT NULL,      -- absolute path of the target
    slug        TEXT NOT NULL,
    finding_id  TEXT,
    kind        TEXT NOT NULL,
    prompt      TEXT NOT NULL,
    status      TEXT NOT NULL,      -- queued | running | succeeded | failed | cancelled | interrupted
    started_at  TEXT,
    finished_at TEXT,
    exit_code   INTEGER,
    cost_usd    REAL,
    error       TEXT
);
CREATE TABLE IF NOT EXISTS submissions (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    project     TEXT NOT NULL,
    finding_id  TEXT NOT NULL,
    destination TEXT NOT NULL,      -- owner/repo
    method      TEXT NOT NULL,      -- draft | report
    mode        TEXT NOT NULL,      -- test | real
    ok          INTEGER NOT NULL,
    ghsa_id     TEXT,
    url         TEXT,
    error       TEXT
);
"""

JOB_FIELDS = ("status", "started_at", "finished_at", "exit_code", "cost_usd", "error")


def default_data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "vuln-tracker"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _hash(token: str) -> str:
    # Tokens are 256-bit random values, so a plain SHA-256 is enough (no brute-force risk).
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class TokenInfo:
    id: int
    name: str
    scopes: tuple[str, ...]
    created_at: str
    last_used_at: str | None
    revoked_at: str | None

    def allows(self, scope: str) -> bool:
        return scope in self.scopes


class Store:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.lock_dir = data_dir / "locks"
        self.lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(data_dir, 0o700)
        self.db_path = data_dir / "tracker.db"
        with self._db() as db:
            db.executescript(_SCHEMA)
            columns = {r["name"] for r in db.execute("PRAGMA table_info(jobs)")}
            if "isolation" not in columns:        # added after the first release of the jobs table
                db.execute("ALTER TABLE jobs ADD COLUMN isolation TEXT")
        os.chmod(self.db_path, 0o600)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    # ── tokens ────────────────────────────────────────────────────────────

    def create_token(self, name: str, scopes: list[str]) -> str:
        bad = [s for s in scopes if s not in SCOPES]
        if bad or not scopes:
            raise ValueError(f"scope không hợp lệ: {bad or scopes}; chọn trong {SCOPES}")
        if "write" in scopes and "read" not in scopes:
            scopes = ["read", *scopes]
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        with self._db() as db:
            try:
                db.execute("INSERT INTO tokens (name, token_hash, scopes, created_at) VALUES (?, ?, ?, ?)",
                           (name, _hash(token), ",".join(dict.fromkeys(scopes)), _now()))
            except sqlite3.IntegrityError:
                raise ValueError(f"đã có token tên '{name}'") from None
        return token

    def verify_token(self, token: str | None) -> TokenInfo | None:
        if not token or not token.startswith(TOKEN_PREFIX):
            return None
        with self._db() as db:
            row = db.execute("SELECT * FROM tokens WHERE token_hash = ? AND revoked_at IS NULL",
                             (_hash(token),)).fetchone()
            if not row:
                return None
            db.execute("UPDATE tokens SET last_used_at = ? WHERE id = ?", (_now(), row["id"]))
        return self._token(row)

    def list_tokens(self) -> list[TokenInfo]:
        with self._db() as db:
            return [self._token(r) for r in db.execute("SELECT * FROM tokens ORDER BY id")]

    def revoke_token(self, name: str) -> bool:
        with self._db() as db:
            cur = db.execute("UPDATE tokens SET revoked_at = ? WHERE name = ? AND revoked_at IS NULL",
                             (_now(), name))
            return cur.rowcount > 0

    @staticmethod
    def _token(row) -> TokenInfo:
        return TokenInfo(row["id"], row["name"], tuple(row["scopes"].split(",")),
                         row["created_at"], row["last_used_at"], row["revoked_at"])

    # ── notes & events ────────────────────────────────────────────────────

    def add_note(self, project: Path, finding_id: str, text: str, actor: str) -> dict:
        ts = _now()
        with self._db() as db:
            cur = db.execute("INSERT INTO notes (ts, actor, project, finding_id, text) VALUES (?, ?, ?, ?, ?)",
                             (ts, actor, str(project), finding_id, text))
        return {"id": cur.lastrowid, "ts": ts, "actor": actor, "finding_id": finding_id, "text": text}

    def notes(self, project: Path, finding_id: str | None = None) -> list[dict]:
        q, args = "SELECT id, ts, actor, finding_id, text FROM notes WHERE project = ?", [str(project)]
        if finding_id:
            q, args = q + " AND finding_id = ?", args + [finding_id]
        with self._db() as db:
            return [dict(r) for r in db.execute(q + " ORDER BY id DESC", args)]

    def log_event(self, project: Path, finding_id: str | None, action: str, detail: dict, actor: str) -> None:
        with self._db() as db:
            db.execute("INSERT INTO events (ts, actor, project, finding_id, action, detail) VALUES (?, ?, ?, ?, ?, ?)",
                       (_now(), actor, str(project), finding_id, action, json.dumps(detail, ensure_ascii=False)))

    def events(self, project: Path, finding_id: str | None = None, limit: int = 200) -> list[dict]:
        q, args = "SELECT ts, actor, finding_id, action, detail FROM events WHERE project = ?", [str(project)]
        if finding_id:
            q, args = q + " AND finding_id = ?", args + [finding_id]
        with self._db() as db:
            rows = db.execute(q + " ORDER BY id DESC LIMIT ?", args + [limit])
            return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]

    # ── jobs ──────────────────────────────────────────────────────────────

    def create_job(self, actor: str, project: Path, slug: str, finding_id: str | None, kind: str, prompt: str,
                   isolation: str | None = None) -> int:
        with self._db() as db:
            cur = db.execute("INSERT INTO jobs (created_at, actor, project, slug, finding_id, kind, prompt, status, "
                             "isolation) VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?)",
                             (_now(), actor, str(project), slug, finding_id, kind, prompt, isolation))
            return cur.lastrowid

    def update_job(self, job_id: int, **fields) -> None:
        bad = set(fields) - set(JOB_FIELDS)
        if bad:
            raise ValueError(f"unknown job fields {bad}")
        if not fields:
            return
        with self._db() as db:
            db.execute(f"UPDATE jobs SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
                       (*fields.values(), job_id))

    def job(self, job_id: int) -> dict | None:
        with self._db() as db:
            row = db.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            return dict(row) if row else None

    def jobs(self, project: Path | None = None, finding_id: str | None = None, limit: int = 100) -> list[dict]:
        q, args = "SELECT * FROM jobs WHERE 1 = 1", []
        if project:
            q, args = q + " AND project = ?", args + [str(project)]
        if finding_id:
            q, args = q + " AND finding_id = ?", args + [finding_id]
        with self._db() as db:
            return [dict(r) for r in db.execute(q + " ORDER BY id DESC LIMIT ?", args + [limit])]

    def interrupt_unfinished_jobs(self) -> int:
        """Called at startup: jobs left queued/running by a previous process will never finish."""
        with self._db() as db:
            cur = db.execute("UPDATE jobs SET status = 'interrupted', finished_at = ? "
                             "WHERE status IN ('queued', 'running')", (_now(),))
            return cur.rowcount

    # ── advisory submissions ──────────────────────────────────────────────

    def add_submission(self, actor: str, project: Path, finding_id: str, destination: str, method: str,
                       mode: str, ok: bool, ghsa_id: str | None, url: str | None, error: str | None) -> dict:
        ts = _now()
        with self._db() as db:
            cur = db.execute("INSERT INTO submissions (ts, actor, project, finding_id, destination, method, mode, ok, "
                             "ghsa_id, url, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (ts, actor, str(project), finding_id, destination, method, mode, int(ok), ghsa_id, url, error))
        return {"id": cur.lastrowid, "ts": ts, "destination": destination, "method": method, "mode": mode,
                "ok": ok, "ghsa_id": ghsa_id, "url": url, "error": error}

    def submissions(self, project: Path, finding_id: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM submissions WHERE project = ?", [str(project)]
        if finding_id:
            q, args = q + " AND finding_id = ?", args + [finding_id]
        with self._db() as db:
            return [{**dict(r), "ok": bool(r["ok"])} for r in db.execute(q + " ORDER BY id DESC", args)]

    def lock_path(self, target: Path) -> Path:
        return self.lock_dir / (hashlib.sha1(str(target.resolve()).encode()).hexdigest() + ".lock")
