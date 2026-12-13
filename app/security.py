"""Security utilities: password hashing, server-side sessions, filename sanitization, and CSP headers."""

from __future__ import annotations

import hashlib
import hmac
import mimetypes
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request, Response, status

from app.config import Settings, get_settings
from app.db import DBConnection, get_tx

NO_CACHE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
}

ACTIVE_EXTENSIONS = frozenset({".html", ".htm", ".svg", ".svgz", ".xhtml", ".xml", ".xsl", ".mhtml"})
ACTIVE_MIME_TYPES = frozenset(
    {
        "text/html",
        "image/svg+xml",
        "application/xhtml+xml",
        "text/xml",
        "application/xml",
    }
)

SAFE_TEXT_EXTENSIONS = frozenset(
    {".txt", ".md", ".csv", ".json", ".log", ".py", ".js", ".ts", ".css", ".yml", ".yaml", ".sql"}
)
SAFE_TEXT_MIME_TYPES = frozenset(
    {"text/plain", "text/csv", "text/markdown", "application/json"}
)

SAFE_IMAGE_MIME_TYPES = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp"})
SAFE_PDF_MIME_TYPE = "application/pdf"


def hash_password(password: str) -> str:
    """Hash password with a random 16-byte salt using scrypt."""
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify password against stored scrypt hash using constant-time comparison."""
    try:
        scheme, n_str, r_str, p_str, salt_hex, hash_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError):
        return False


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_session(db: DBConnection, user_id: str, settings: Settings) -> str:
    """Create a persistent server-side session and return the raw cookie token."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=settings.session_ttl_hours)
    db.execute(
        """
        INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (str(uuid.uuid4()), user_id, token_hash, now.isoformat(), expires_at.isoformat()),
    )
    return raw_token


def set_session_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
        max_age=settings.session_ttl_hours * 3600,
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


def _parse_dt(value: datetime | str) -> datetime:
    if isinstance(value, str):
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        dt = value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_current_user(request: Request) -> dict[str, Any]:
    """Authenticate request via HttpOnly session cookie backed by PostgreSQL sessions table."""
    settings = get_settings()
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers=NO_CACHE_HEADERS,
        )

    token_hash = hash_session_token(raw_token)
    with get_tx(settings) as db:
        row = db.fetchone(
            """
            SELECT u.id, u.email, u.full_name, u.role, s.expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = %s
            """,
            (token_hash,),
        )
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked session",
                headers=NO_CACHE_HEADERS,
            )

        if _parse_dt(row["expires_at"]) <= datetime.now(timezone.utc):
            db.execute("DELETE FROM sessions WHERE token_hash = %s", (token_hash,))
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired",
                headers=NO_CACHE_HEADERS,
            )

    return {
        "id": str(row["id"]),
        "email": row["email"],
        "full_name": row["full_name"],
        "role": row["role"],
    }


def sanitize_filename(raw_name: str | None) -> str:
    """Strip path traversal, null bytes, control chars, and unsafe characters from filenames."""
    name = (raw_name or "").replace("\x00", "").strip()
    # Split on both POSIX and Windows separators regardless of host OS
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name)
    name = name.lstrip(".")
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    # Collapse consecutive dots to prevent traversal artifacts
    name = re.sub(r"\.{2,}", ".", name).strip("._")
    if not name:
        return "document"
    if len(name) > 150:
        stem, ext = os.path.splitext(name)
        name = stem[: 150 - len(ext)] + ext
    return name


def infer_content_type(filename: str, provided_type: str | None) -> str:
    """Infer safe MIME type from sanitized filename, falling back to provided type or octet-stream."""
    guessed, _ = mimetypes.guess_type(filename)
    ext = os.path.splitext(filename)[1].lower()
    if ext == ".md":
        return "text/markdown"
    if ext == ".svg":
        return "image/svg+xml"
    if guessed:
        return guessed
    if provided_type and "/" in provided_type and len(provided_type) < 100:
        return provided_type.split(";")[0].strip().lower()
    return "application/octet-stream"


def classify_view_delivery(filename: str, content_type: str) -> tuple[str, str | None]:
    """Return (delivery_mode, response_media_type) for /view.

    delivery_mode:
      - 'neutralized_text': active HTML/SVG/XML forced to text/plain with strict CSP sandbox
      - 'inline_text': safe plain text/code/json rendered as text/plain or application/json with CSP sandbox
      - 'inline_media': safe raster image or PDF rendered inline
      - 'binary': non-previewable binary (blocked for view-only users on /view)
    """
    ext = os.path.splitext(filename)[1].lower()
    mime = (content_type or "application/octet-stream").split(";")[0].strip().lower()

    if ext in ACTIVE_EXTENSIONS or mime in ACTIVE_MIME_TYPES:
        return "neutralized_text", "text/plain; charset=utf-8"

    if ext in SAFE_TEXT_EXTENSIONS or mime in SAFE_TEXT_MIME_TYPES or mime.startswith("text/"):
        if mime == "application/json" or ext == ".json":
            return "inline_text", "application/json; charset=utf-8"
        return "inline_text", "text/plain; charset=utf-8"

    if mime in SAFE_IMAGE_MIME_TYPES:
        return "inline_media", mime

    if mime == SAFE_PDF_MIME_TYPE or ext == ".pdf":
        return "inline_media", SAFE_PDF_MIME_TYPE

    return "binary", mime


def parse_uuid(value: str, label: str = "ID") -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {label} format",
            headers=NO_CACHE_HEADERS,
        ) from exc
