"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int, minimum: int = 1) -> int:
    if value is None:
        return default
    try:
        return max(minimum, int(value.strip()))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    app_name: str
    database_url: str
    require_postgres: bool
    cookie_secure: bool
    db_pool_min_size: int
    db_pool_max_size: int
    rate_limit_enabled: bool
    auth_rate_limit_per_min: int
    upload_rate_limit_per_min: int
    session_cookie_name: str = "trustvault_session"
    session_ttl_hours: int = 24
    max_upload_bytes: int = 10 * 1024 * 1024  # 10 MB


def get_settings() -> Settings:
    db_url = os.getenv("DATABASE_URL", "").strip()
    if not db_url:
        db_url = "sqlite:///./trustvault_dev.db"

    # Normalize Render/Heroku postgres:// scheme for psycopg
    if db_url.startswith("postgres://"):
        db_url = "postgresql://" + db_url[len("postgres://") :]

    return Settings(
        app_name=os.getenv("APP_NAME", "TrustVault"),
        database_url=db_url,
        require_postgres=_as_bool(os.getenv("TRUSTVAULT_REQUIRE_POSTGRES"), False),
        cookie_secure=_as_bool(os.getenv("COOKIE_SECURE"), False),
        db_pool_min_size=_as_int(os.getenv("DB_POOL_MIN_SIZE"), 1, minimum=1),
        db_pool_max_size=_as_int(os.getenv("DB_POOL_MAX_SIZE"), 10, minimum=2),
        rate_limit_enabled=_as_bool(os.getenv("RATE_LIMIT_ENABLED"), True),
        auth_rate_limit_per_min=_as_int(os.getenv("AUTH_RATE_LIMIT_PER_MIN"), 30, minimum=1),
        upload_rate_limit_per_min=_as_int(os.getenv("UPLOAD_RATE_LIMIT_PER_MIN"), 40, minimum=1),
    )
