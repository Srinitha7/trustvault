"""Database connection pooling, transaction management, and migrations."""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.config import Settings, get_settings

logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"

_POOL_LOCK = threading.Lock()
_PG_POOL: ConnectionPool | None = None
_PG_POOL_DSN: str | None = None

SQLITE_INIT_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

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
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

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
CREATE INDEX IF NOT EXISTS idx_documents_owner_created ON documents(owner_id, created_at DESC);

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
CREATE INDEX IF NOT EXISTS idx_shares_user_updated ON document_shares(user_id, updated_at DESC);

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
CREATE INDEX IF NOT EXISTS idx_audit_owner_id_desc ON audit_logs(owner_id, id DESC);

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


def _get_pg_pool(cfg: Settings) -> ConnectionPool:
    """Return a lazily initialized, self-healing psycopg ConnectionPool."""
    global _PG_POOL, _PG_POOL_DSN
    with _POOL_LOCK:
        if _PG_POOL is not None and _PG_POOL_DSN == cfg.database_url:
            return _PG_POOL
        if _PG_POOL is not None:
            _PG_POOL.close()
        _PG_POOL = ConnectionPool(
            conninfo=cfg.database_url,
            min_size=cfg.db_pool_min_size,
            max_size=cfg.db_pool_max_size,
            max_idle=300,
            timeout=10,
            check=ConnectionPool.check_connection,
            open=True,
        )
        _PG_POOL_DSN = cfg.database_url
        return _PG_POOL


def close_pg_pool() -> None:
    global _PG_POOL, _PG_POOL_DSN
    with _POOL_LOCK:
        if _PG_POOL is not None:
            _PG_POOL.close()
            _PG_POOL = None
            _PG_POOL_DSN = None


def init_db(settings: Settings | None = None) -> None:
    """Apply all sorted idempotent SQL migrations and triggers."""
    cfg = settings or get_settings()
    if cfg.require_postgres and not is_postgres_url(cfg.database_url):
        raise RuntimeError("TRUSTVAULT_REQUIRE_POSTGRES=true requires a postgresql:// DATABASE_URL")

    if is_postgres_url(cfg.database_url):
        migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        with psycopg.connect(cfg.database_url) as conn:
            with conn.cursor() as cur:
                # Serialize concurrent startup migrations across multi-worker processes
                cur.execute("SELECT pg_advisory_lock(884422)")
                try:
                    for path in migration_files:
                        cur.execute(path.read_text(encoding="utf-8"))
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    cur.execute("SELECT pg_advisory_unlock(884422)")
                    conn.commit()
    else:
        db_path = _sqlite_path_from_url(cfg.database_url)
        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(parent, exist_ok=True)
        logger.warning("Running in local SQLite compatibility mode (%s).", db_path)
        conn = sqlite3.connect(db_path, check_same_thread=False, timeout=15.0)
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
        pool = _get_pg_pool(cfg)
        with pool.connection() as conn:
            try:
                yield DBConnection(conn, "postgres")
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    else:
        db_path = _sqlite_path_from_url(cfg.database_url)
        conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None, timeout=15.0)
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


def check_db_health(settings: Settings | None = None) -> dict[str, Any]:
    """Verify database connectivity and report pool status."""
    cfg = settings or get_settings()
    try:
        with get_tx(cfg) as db:
            row = db.fetchone("SELECT 1 AS ok")
        healthy = bool(row and row.get("ok") == 1)
    except Exception as exc:
        return {"healthy": False, "dialect": "postgres" if is_postgres_url(cfg.database_url) else "sqlite", "error": str(exc)}

    if is_postgres_url(cfg.database_url):
        stats = _get_pg_pool(cfg).get_stats()
        return {
            "healthy": healthy,
            "dialect": "postgres",
            "pool": {
                "size": stats.get("pool_size", 0),
                "available": stats.get("pool_available", 0),
                "requests_waiting": stats.get("requests_waiting", 0),
            },
        }
    return {"healthy": healthy, "dialect": "sqlite", "pool": None}
