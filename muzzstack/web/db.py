"""SQLite storage for the web panel (users, sessions, sites, audit log)."""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

DB_PATH = os.environ.get("MUZZSTACK_DB", "/var/lib/muzzstack-web/panel.db")

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'client')),
    totp_secret   TEXT,
    totp_enabled  INTEGER NOT NULL DEFAULT 0,
    totp_last     INTEGER NOT NULL DEFAULT 0,
    disabled      INTEGER NOT NULL DEFAULT 0,
    max_sites     INTEGER NOT NULL DEFAULT 3,
    memory_mb     INTEGER NOT NULL DEFAULT 512,
    cpus          REAL    NOT NULL DEFAULT 1.0,
    allowed_types TEXT    NOT NULL DEFAULT 'static,php,node,python',
    theme         TEXT    NOT NULL DEFAULT 'system',
    created_at    INTEGER NOT NULL,
    last_login    INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    mfa_ok     INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    ip         TEXT,
    user_agent TEXT
);

CREATE TABLE IF NOT EXISTS sites (
    id         TEXT PRIMARY KEY,
    owner_id   INTEGER NOT NULL REFERENCES users(id),
    name       TEXT NOT NULL,
    type       TEXT NOT NULL,
    domains    TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (owner_id, name)
);

CREATE TABLE IF NOT EXISTS jobs (
    id         TEXT PRIMARY KEY,
    user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    site_id    TEXT,
    kind       TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,
    actor_id   INTEGER,
    subject_id INTEGER,
    action     TEXT NOT NULL,
    target     TEXT,
    ip         TEXT,
    detail     TEXT
);
CREATE INDEX IF NOT EXISTS audit_subject ON audit(subject_id, ts);

CREATE TABLE IF NOT EXISTS login_attempts (
    key TEXT NOT NULL,
    ts  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_attempts_key ON login_attempts(key, ts);
"""

_local = threading.local()


def conn() -> sqlite3.Connection:
    c = getattr(_local, "conn", None)
    if c is None or getattr(_local, "path", None) != DB_PATH:
        c = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA busy_timeout=5000")
        _local.conn = c
        _local.path = DB_PATH
    return c


def init() -> None:
    d = os.path.dirname(DB_PATH)
    if d:
        os.makedirs(d, exist_ok=True)
    conn().executescript(SCHEMA)
    _migrate()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def _migrate() -> None:
    cols = {r["name"] for r in conn().execute("PRAGMA table_info(users)")}
    if "theme" not in cols:
        conn().execute("ALTER TABLE users ADD COLUMN theme TEXT NOT NULL DEFAULT 'system'")


def one(sql: str, *args: Any) -> sqlite3.Row | None:
    return conn().execute(sql, args).fetchone()


def all_(sql: str, *args: Any) -> list[sqlite3.Row]:
    return conn().execute(sql, args).fetchall()


def exec_(sql: str, *args: Any) -> int:
    cur = conn().execute(sql, args)
    return cur.lastrowid or cur.rowcount


@contextmanager
def tx() -> Iterator[sqlite3.Connection]:
    c = conn()
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
        c.execute("COMMIT")
    except BaseException:
        c.execute("ROLLBACK")
        raise


def now() -> int:
    return int(time.time())


def audit(actor_id: int | None, subject_id: int | None, action: str,
          target: str | None = None, ip: str | None = None, detail: str | None = None) -> None:
    exec_("INSERT INTO audit (ts, actor_id, subject_id, action, target, ip, detail) VALUES (?,?,?,?,?,?,?)",
          now(), actor_id, subject_id, action, target, ip, (detail or "")[:500])
