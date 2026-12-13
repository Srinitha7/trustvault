"""Database connection, transaction, and migration helpers (PostgreSQL primary + SQLite local test fallback)."""

from __future__ import annotations

import logging
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import psycopg
from psycopg.rows import dict_row

from app.config import Settings, get_settings

logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"

SQLITE_INIT_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
    sha256_hex TEXT NOT NULL,
    content BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_documents_owner_id ON documents(owner_id);

CREATE TABLE IF NOT EXISTS document_shares (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    permission TEXT NOT NULL CHECK (permission IN ('view', 'download')),
    granted_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (document_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_shares_document_id ON document_shares(document_id);
CREATE INDEX IF NOT EXISTS idx_shares_user_id ON document_shares(user_id);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id TEXT,
    actor_email TEXT NOT NULL,
    owner_id TEXT,
    action TEXT NOT NULL CHECK (action IN ('login', 'upload', 'share', 'revoke', 'view', 'download', 'delete')),
    document_id TEXT,
    document_title TEXT,
    target_email TEXT,
    permission TEXT,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_document_id ON audit_logs(document_id);
CREATE INDEX IF NOT EXISTS idx_audit_owner_id ON audit_logs(owner_id);
CREATE INDEX IF NOT EXISTS idx_audit_actor_id ON audit_logs(actor_id);

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE is prohibited');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE is prohibited');
END;
"""


class DBConnection:
    """Thin uniform wrapper over psycopg and sqlite3 connections inside a transaction."""

    def __init__(self, conn: Any, dialect: str) -> None:
        self.conn = conn
        self.dialect = dialect

    def _adapt_sql(self, sql: str) -> str:
        if self.dialect == "sqlite":
            return sql.replace("%s", "?")
        return sql

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        adapted = self._adapt_sql(sql)
        if self.dialect == "sqlite":
            self.conn.execute(adapted, params)
        else:
            with self.conn.cursor() as cur:
                cur.execute(adapted, params)

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        adapted = self._adapt_sql(sql)
        if self.dialect == "sqlite":
            cur = self.conn.execute(adapted, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None
        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute(adapted, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        adapted = self._adapt_sql(sql)
        if self.dialect == "sqlite":
            cur = self.conn.execute(adapted, params)
            return [dict(r) for r in cur.fetchall()]
        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute(adapted, params)
            return [dict(r) for r in cur.fetchall()]

    def acquire_audit_lock(self) -> None:
        """Serialize audit chain appends inside the active transaction."""
        if self.dialect == "postgres":
            self.execute("SELECT pg_advisory_xact_lock(948271)")


def is_postgres_url(database_url: str) -> bool:
    return database_url.startswith("postgresql://")


def _sqlite_path_from_url(database_url: str) -> str:
    if not database_url.startswith("sqlite:///"):
        raise ValueError(f"Unsupported DATABASE_URL scheme: {database_url}")
    path = database_url[len("sqlite:///") :]
    return path or ":memory:"


def init_db(settings: Settings | None = None) -> None:
    """Apply idempotent schema and immutability triggers."""
    cfg = settings or get_settings()
    if cfg.require_postgres and not is_postgres_url(cfg.database_url):
        raise RuntimeError("TRUSTVAULT_REQUIRE_POSTGRES=true requires a postgresql:// DATABASE_URL")

    if is_postgres_url(cfg.database_url):
        sql = (MIGRATIONS_DIR / "001_init.sql").read_text(encoding="utf-8")
        with psycopg.connect(cfg.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
            conn.commit()
    else:
        db_path = _sqlite_path_from_url(cfg.database_url)
        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(parent, exist_ok=True)
        logger.warning("Running in local SQLite compatibility mode (%s).", db_path)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        try:
            conn.executescript(SQLITE_INIT_SQL)
            conn.commit()
        finally:
            conn.close()


@contextmanager
def get_tx(settings: Settings | None = None) -> Iterator[DBConnection]:
    """Yield a transactional DBConnection that commits on success and rolls back on error."""
    cfg = settings or get_settings()
    if cfg.require_postgres and not is_postgres_url(cfg.database_url):
        raise RuntimeError("TRUSTVAULT_REQUIRE_POSTGRES=true requires a postgresql:// DATABASE_URL")

    if is_postgres_url(cfg.database_url):
        with psycopg.connect(cfg.database_url) as conn:
            try:
                yield DBConnection(conn, "postgres")
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    else:
        db_path = _sqlite_path_from_url(cfg.database_url)
        conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield DBConnection(conn, "sqlite")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
