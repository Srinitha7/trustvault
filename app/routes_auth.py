"""Authentication routes: signup, login, logout, and session profile."""

from __future__ import annotations

from datetime import datetime, timezone
import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.audit import append_audit_log
from app.config import get_settings
from app.db import get_tx
from app.rate_limit import enforce_rate_limit
from app.security import (
    NO_CACHE_HEADERS,
    clear_session_cookie,
    create_session,
    get_current_user,
    hash_password,
    hash_session_token,
    set_session_cookie,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class SignupRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=6, max_length=128)
    full_name: str = Field(default="", max_length=120)
    # Intentionally accept/ignore any supplied role field while ALWAYS forcing 'user' (G4).
    role: str | None = None


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


@router.post("/signup", status_code=status.HTTP_201_CREATED)
def signup(payload: SignupRequest, request: Request) -> JSONResponse:
    settings = get_settings()
    enforce_rate_limit(request, "auth", settings.auth_rate_limit_per_min)
    email = payload.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address")
    if len(payload.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")

    full_name = payload.full_name.strip() or email.split("@")[0]
    user_id = str(uuid.uuid4())
    pw_hash = hash_password(payload.password)

    with get_tx(settings) as db:
        existing = db.fetchone("SELECT id FROM users WHERE email = %s", (email,))
        if existing is not None:
            raise HTTPException(status_code=409, detail="An account with this email already exists")

        # G4: Public signup MUST always force role = 'user'
        db.execute(
            """
            INSERT INTO users (id, email, full_name, password_hash, role, created_at)
            VALUES (%s, %s, %s, %s, 'user', CURRENT_TIMESTAMP)
            """,
            (user_id, email, full_name, pw_hash),
        )
        raw_token = create_session(db, user_id, settings)

    resp = JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            "user": {
                "id": user_id,
                "email": email,
                "full_name": full_name,
                "role": "user",
            }
        },
        headers=NO_CACHE_HEADERS,
    )
    set_session_cookie(resp, raw_token, settings)
    return resp


@router.post("/login")
def login(payload: LoginRequest, request: Request) -> JSONResponse:
    settings = get_settings()
    enforce_rate_limit(request, "auth", settings.auth_rate_limit_per_min)
    email = payload.email.strip().lower()

    with get_tx(settings) as db:
        user = db.fetchone(
            "SELECT id, email, full_name, password_hash, role FROM users WHERE email = %s",
            (email,),
        )
        if user is None or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
                headers=NO_CACHE_HEADERS,
            )

        user_id = str(user["id"])
        db.execute(
            "DELETE FROM sessions WHERE expires_at <= %s",
            (datetime.now(timezone.utc).isoformat(),),
        )
        raw_token = create_session(db, user_id, settings)
        append_audit_log(
            db,
            actor_id=user_id,
            actor_email=user["email"],
            owner_id=user_id,
            action="login",
            document_id=None,
            document_title=None,
            details=f"{user['email']} signed in",
        )

    resp = JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "user": {
                "id": user_id,
                "email": user["email"],
                "full_name": user["full_name"],
                "role": user["role"],
            }
        },
        headers=NO_CACHE_HEADERS,
    )
    set_session_cookie(resp, raw_token, settings)
    return resp


@router.post("/logout")
def logout(request: Request) -> JSONResponse:
    settings = get_settings()
    raw_token = request.cookies.get(settings.session_cookie_name)
    if raw_token:
        token_hash = hash_session_token(raw_token)
        with get_tx(settings) as db:
            db.execute("DELETE FROM sessions WHERE token_hash = %s", (token_hash,))

    resp = JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"ok": True},
        headers=NO_CACHE_HEADERS,
    )
    clear_session_cookie(resp, settings)
    return resp


@router.get("/me")
def me(current_user: dict[str, Any] = Depends(get_current_user)) -> JSONResponse:
    return JSONResponse(content={"user": current_user}, headers=NO_CACHE_HEADERS)
