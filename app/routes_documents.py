"""Document upload, metadata, sharing, revocation, viewing, downloading, deletion, and dashboard routes."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.audit import append_audit_log, format_utc_iso, serialize_audit_row, verify_audit_chain
from app.config import get_settings
from app.db import DBConnection, get_tx
from app.rate_limit import enforce_rate_limit
from app.security import (
    NO_CACHE_HEADERS,
    classify_view_delivery,
    get_current_user,
    infer_content_type,
    parse_uuid,
    sanitize_filename,
)

router = APIRouter(prefix="/api", tags=["documents"])


class ShareRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    permission: str = Field(..., pattern="^(view|download)$")


class RevokeRequest(BaseModel):
    user_id: str | None = None
    email: str | None = None


def _get_doc_and_access(
    db: DBConnection,
    doc_id: str,
    user: dict[str, Any],
    forbidden_detail: str = "You do not have permission to access this document",
) -> tuple[dict[str, Any], str]:
    """Fetch document metadata and evaluate live DB access role ('owner', 'admin', 'download', 'view')."""
    doc = db.fetchone(
        """
        SELECT d.id, d.owner_id, u.email AS owner_email, d.title, d.filename,
               d.content_type, d.size_bytes, d.sha256_hex, d.created_at
        FROM documents d
        JOIN users u ON u.id = d.owner_id
        WHERE d.id = %s
        """,
        (doc_id,),
    )
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
            headers=NO_CACHE_HEADERS,
        )

    if str(doc["owner_id"]) == user["id"]:
        return doc, "owner"
    if user["role"] == "admin":
        return doc, "admin"

    share = db.fetchone(
        """
        SELECT permission
        FROM document_shares
        WHERE document_id = %s AND user_id = %s
        """,
        (doc_id, user["id"]),
    )
    if share is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=forbidden_detail,
            headers=NO_CACHE_HEADERS,
        )

    return doc, share["permission"]


def _require_owner_or_admin(db: DBConnection, doc_id: str, user: dict[str, Any]) -> dict[str, Any]:
    owner_msg = "Only the document owner or an admin can perform this action"
    doc, access = _get_doc_and_access(db, doc_id, user, forbidden_detail=owner_msg)
    if access not in {"owner", "admin"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=owner_msg,
            headers=NO_CACHE_HEADERS,
        )
    return doc


def _serialize_doc(doc: dict[str, Any], permission: str, shares: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(doc["id"]),
        "owner_id": str(doc["owner_id"]),
        "owner_email": doc["owner_email"],
        "title": doc["title"],
        "filename": doc["filename"],
        "content_type": doc["content_type"],
        "size_bytes": doc["size_bytes"],
        "sha256_hex": doc["sha256_hex"],
        "created_at": format_utc_iso(doc["created_at"]),
        "permission": permission,
    }
    if shares is not None:
        payload["shares"] = shares
    return payload


@router.get("/dashboard")
def get_dashboard(current_user: dict[str, Any] = Depends(get_current_user)) -> JSONResponse:
    settings = get_settings()
    with get_tx(settings) as db:
        user_row = db.fetchone(
            "SELECT created_at FROM users WHERE id = %s",
            (current_user["id"],),
        )
        owned_stats = db.fetchone(
            """
            SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes
            FROM documents
            WHERE owner_id = %s
            """,
            (current_user["id"],),
        )
        shared_with_me_row = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM document_shares WHERE user_id = %s",
            (current_user["id"],),
        )
        private_docs_row = db.fetchone(
            """
            SELECT COUNT(*) AS cnt
            FROM documents d
            WHERE d.owner_id = %s
              AND NOT EXISTS (SELECT 1 FROM document_shares ds WHERE ds.document_id = d.id)
            """,
            (current_user["id"],),
        )
        outgoing_rows = db.fetchall(
            """
            SELECT ds.id AS share_id, ds.document_id, d.title AS document_title,
                   d.filename, ds.user_id AS recipient_id, u.email AS recipient_email,
                   ds.permission, ds.updated_at
            FROM document_shares ds
            JOIN documents d ON d.id = ds.document_id
            JOIN users u ON u.id = ds.user_id
            WHERE d.owner_id = %s
            ORDER BY ds.updated_at DESC
            """,
            (current_user["id"],),
        )
        incoming_rows = db.fetchall(
            """
            SELECT d.id AS document_id, d.title AS document_title, d.filename,
                   d.size_bytes, u.email AS owner_email, ds.permission, ds.updated_at
            FROM document_shares ds
            JOIN documents d ON d.id = ds.document_id
            JOIN users u ON u.id = d.owner_id
            WHERE ds.user_id = %s
            ORDER BY ds.updated_at DESC
            LIMIT 6
            """,
            (current_user["id"],),
        )
        audit_row = db.fetchone(
            """
            SELECT COUNT(*) AS cnt
            FROM audit_logs
            WHERE owner_id = %s OR (document_id IS NULL AND actor_id = %s)
            """,
            (current_user["id"], current_user["id"]),
        )
        recent_audit_rows = db.fetchall(
            """
            SELECT id, actor_id, actor_email, owner_id, action,
                   document_id, document_title, target_email, permission,
                   details, created_at, prev_hash, entry_hash
            FROM audit_logs
            WHERE owner_id = %s OR (document_id IS NULL AND actor_id = %s)
            ORDER BY id DESC
            LIMIT 6
            """,
            (current_user["id"], current_user["id"]),
        )
        integrity = verify_audit_chain(db)

    outgoing = [
        {
            "share_id": str(r["share_id"]),
            "document_id": str(r["document_id"]),
            "document_title": r["document_title"],
            "filename": r["filename"],
            "recipient_id": str(r["recipient_id"]),
            "recipient_email": r["recipient_email"],
            "permission": r["permission"],
            "updated_at": format_utc_iso(r["updated_at"]),
        }
        for r in outgoing_rows
    ]
    incoming = [
        {
            "id": str(r["document_id"]),
            "title": r["document_title"],
            "filename": r["filename"],
            "size_bytes": r["size_bytes"],
            "owner_email": r["owner_email"],
            "permission": r["permission"],
            "updated_at": format_utc_iso(r["updated_at"]),
        }
        for r in incoming_rows
    ]
    view_shares = sum(1 for s in outgoing if s["permission"] == "view")
    download_shares = sum(1 for s in outgoing if s["permission"] == "download")

    return JSONResponse(
        content={
            "user": {
                **current_user,
                "created_at": format_utc_iso(user_row["created_at"]) if user_row else None,
            },
            "counts": {
                "owned": owned_stats["cnt"] if owned_stats else 0,
                "private_owned": private_docs_row["cnt"] if private_docs_row else 0,
                "outgoing_shares": len(outgoing),
                "outgoing_view_shares": view_shares,
                "outgoing_download_shares": download_shares,
                "shared_with_me": shared_with_me_row["cnt"] if shared_with_me_row else 0,
                "audit_events": audit_row["cnt"] if audit_row else 0,
                "storage_bytes": int(owned_stats["total_bytes"]) if owned_stats else 0,
            },
            "outgoing_transfers": outgoing,
            "incoming_shares": incoming,
            "recent_activity": [serialize_audit_row(r) for r in recent_audit_rows],
            "integrity": integrity,
            "guarantees": [
                {"code": "Private", "label": "Documents remain private and unreachable until explicitly shared"},
                {"code": "Instant", "label": "Revoking access stops viewing and downloading immediately"},
                {"code": "Scoped", "label": "View-only access prevents downloads and blocks unsafe scripts"},
                {"code": "Owner", "label": "Only document owners can share, revoke, delete, or view logs"},
                {"code": "Verified", "label": "Every action is permanently recorded in a tamper-proof log"},
            ],
        },
        headers=NO_CACHE_HEADERS,
    )


@router.get("/documents")
def list_documents(
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    settings = get_settings()
    with get_tx(settings) as db:
        owned_rows = db.fetchall(
            """
            SELECT d.id, d.owner_id, u.email AS owner_email, d.title, d.filename,
                   d.content_type, d.size_bytes, d.sha256_hex, d.created_at
            FROM documents d
            JOIN users u ON u.id = d.owner_id
            WHERE d.owner_id = %s
            ORDER BY d.created_at DESC
            LIMIT %s OFFSET %s
            """,
            (current_user["id"], limit, offset),
        )
        shares_rows = db.fetchall(
            """
            SELECT ds.document_id, ds.user_id, u.email, ds.permission, ds.updated_at
            FROM document_shares ds
            JOIN documents d ON d.id = ds.document_id
            JOIN users u ON u.id = ds.user_id
            WHERE d.owner_id = %s
            ORDER BY ds.updated_at DESC
            """,
            (current_user["id"],),
        )
        shared_rows = db.fetchall(
            """
            SELECT d.id, d.owner_id, u.email AS owner_email, d.title, d.filename,
                   d.content_type, d.size_bytes, d.sha256_hex, d.created_at, ds.permission
            FROM document_shares ds
            JOIN documents d ON d.id = ds.document_id
            JOIN users u ON u.id = d.owner_id
            WHERE ds.user_id = %s
            ORDER BY ds.updated_at DESC
            LIMIT %s OFFSET %s
            """,
            (current_user["id"], limit, offset),
        )

    shares_by_doc: dict[str, list[dict[str, Any]]] = {}
    for s in shares_rows:
        did = str(s["document_id"])
        shares_by_doc.setdefault(did, []).append(
            {
                "user_id": str(s["user_id"]),
                "email": s["email"],
                "permission": s["permission"],
                "updated_at": format_utc_iso(s["updated_at"]),
            }
        )

    owned = [_serialize_doc(d, "owner", shares_by_doc.get(str(d["id"]), [])) for d in owned_rows]
    shared_with_me = [_serialize_doc(d, d["permission"]) for d in shared_rows]

    return JSONResponse(
        content={"owned": owned, "shared_with_me": shared_with_me},
        headers=NO_CACHE_HEADERS,
    )


@router.post("/documents", status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str = Form(default=""),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    settings = get_settings()
    enforce_rate_limit(request, "upload", settings.upload_rate_limit_per_min)
    raw_bytes = await file.read(settings.max_upload_bytes + 1)
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file cannot be empty")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File exceeds maximum allowed size of 10 MB",
        )

    safe_name = sanitize_filename(file.filename)
    doc_title = (title or "").strip() or safe_name
    doc_title = doc_title[:180]
    content_type = infer_content_type(safe_name, file.content_type)
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    doc_id = str(uuid.uuid4())

    with get_tx(settings) as db:
        db.execute(
            """
            INSERT INTO documents (id, owner_id, title, filename, content_type, size_bytes, sha256_hex, content, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
            """,
            (
                doc_id,
                current_user["id"],
                doc_title,
                safe_name,
                content_type,
                len(raw_bytes),
                sha256_hex,
                raw_bytes,
            ),
        )
        append_audit_log(
            db,
            actor_id=current_user["id"],
            actor_email=current_user["email"],
            owner_id=current_user["id"],
            action="upload",
            document_id=doc_id,
            document_title=doc_title,
            details=f"{current_user['email']} uploaded '{doc_title}' ({len(raw_bytes)} bytes)",
        )
        doc = db.fetchone(
            """
            SELECT d.id, d.owner_id, u.email AS owner_email, d.title, d.filename,
                   d.content_type, d.size_bytes, d.sha256_hex, d.created_at
            FROM documents d
            JOIN users u ON u.id = d.owner_id
            WHERE d.id = %s
            """,
            (doc_id,),
        )

    assert doc is not None
    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={"document": _serialize_doc(doc, "owner", [])},
        headers=NO_CACHE_HEADERS,
    )


@router.get("/documents/{doc_id}")
def get_document_metadata(
    doc_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    settings = get_settings()

    with get_tx(settings) as db:
        doc, access = _get_doc_and_access(db, valid_doc_id, current_user)
        shares: list[dict[str, Any]] | None = None
        if access in {"owner", "admin"}:
            share_rows = db.fetchall(
                """
                SELECT ds.user_id, u.email, ds.permission, ds.updated_at
                FROM document_shares ds
                JOIN users u ON u.id = ds.user_id
                WHERE ds.document_id = %s
                ORDER BY ds.updated_at DESC
                """,
                (valid_doc_id,),
            )
            shares = [
                {
                    "user_id": str(r["user_id"]),
                    "email": r["email"],
                    "permission": r["permission"],
                    "updated_at": format_utc_iso(r["updated_at"]),
                }
                for r in share_rows
            ]

    return JSONResponse(
        content={"document": _serialize_doc(doc, access, shares)},
        headers=NO_CACHE_HEADERS,
    )


@router.post("/documents/{doc_id}/share")
def share_document(
    doc_id: str,
    payload: ShareRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    target_email = payload.email.strip().lower()
    settings = get_settings()

    with get_tx(settings) as db:
        doc = _require_owner_or_admin(db, valid_doc_id, current_user)
        target_user = db.fetchone(
            "SELECT id, email FROM users WHERE email = %s",
            (target_email,),
        )
        if target_user is None:
            raise HTTPException(
                status_code=404,
                detail=f"No registered user found with email '{target_email}'",
                headers=NO_CACHE_HEADERS,
            )

        target_id = str(target_user["id"])
        if target_id == str(doc["owner_id"]):
            raise HTTPException(
                status_code=400,
                detail="Cannot share a document with its owner",
                headers=NO_CACHE_HEADERS,
            )

        db.execute(
            """
            INSERT INTO document_shares (id, document_id, user_id, permission, granted_by, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            ON CONFLICT (document_id, user_id)
            DO UPDATE SET permission = EXCLUDED.permission,
                          granted_by = EXCLUDED.granted_by,
                          updated_at = CURRENT_TIMESTAMP
            """,
            (str(uuid.uuid4()), valid_doc_id, target_id, payload.permission, current_user["id"]),
        )
        append_audit_log(
            db,
            actor_id=current_user["id"],
            actor_email=current_user["email"],
            owner_id=str(doc["owner_id"]),
            action="share",
            document_id=valid_doc_id,
            document_title=doc["title"],
            target_email=target_user["email"],
            permission=payload.permission,
            details=f"{current_user['email']} shared '{doc['title']}' with {target_user['email']} ({payload.permission})",
        )

    return JSONResponse(
        content={
            "ok": True,
            "share": {
                "document_id": valid_doc_id,
                "user_id": target_id,
                "email": target_user["email"],
                "permission": payload.permission,
            },
        },
        headers=NO_CACHE_HEADERS,
    )


def _revoke_share_tx(
    db: DBConnection, doc: dict[str, Any], target_user: dict[str, Any], actor: dict[str, Any]
) -> None:
    existing = db.fetchone(
        "SELECT id FROM document_shares WHERE document_id = %s AND user_id = %s",
        (str(doc["id"]), str(target_user["id"])),
    )
    if existing is None:
        raise HTTPException(
            status_code=404,
            detail="Share entry not found for that user",
            headers=NO_CACHE_HEADERS,
        )

    db.execute(
        "DELETE FROM document_shares WHERE document_id = %s AND user_id = %s",
        (str(doc["id"]), str(target_user["id"])),
    )
    append_audit_log(
        db,
        actor_id=actor["id"],
        actor_email=actor["email"],
        owner_id=str(doc["owner_id"]),
        action="revoke",
        document_id=str(doc["id"]),
        document_title=doc["title"],
        target_email=target_user["email"],
        details=f"{actor['email']} revoked access to '{doc['title']}' from {target_user['email']}",
    )


@router.delete("/documents/{doc_id}/shares/{target_user_id}")
def revoke_document_share(
    doc_id: str,
    target_user_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    valid_target_id = parse_uuid(target_user_id, "user ID")
    settings = get_settings()

    with get_tx(settings) as db:
        doc = _require_owner_or_admin(db, valid_doc_id, current_user)
        target_user = db.fetchone(
            "SELECT id, email FROM users WHERE id = %s",
            (valid_target_id,),
        )
        if target_user is None:
            raise HTTPException(status_code=404, detail="Target user not found", headers=NO_CACHE_HEADERS)
        _revoke_share_tx(db, doc, target_user, current_user)

    return JSONResponse(content={"ok": True}, headers=NO_CACHE_HEADERS)


@router.post("/documents/{doc_id}/revoke")
def revoke_document_share_post(
    doc_id: str,
    payload: RevokeRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    settings = get_settings()

    with get_tx(settings) as db:
        doc = _require_owner_or_admin(db, valid_doc_id, current_user)
        if payload.user_id:
            uid = parse_uuid(payload.user_id, "user ID")
            target_user = db.fetchone("SELECT id, email FROM users WHERE id = %s", (uid,))
        elif payload.email:
            target_user = db.fetchone(
                "SELECT id, email FROM users WHERE email = %s",
                (payload.email.strip().lower(),),
            )
        else:
            raise HTTPException(status_code=400, detail="Provide user_id or email to revoke")

        if target_user is None:
            raise HTTPException(status_code=404, detail="Target user not found", headers=NO_CACHE_HEADERS)
        _revoke_share_tx(db, doc, target_user, current_user)

    return JSONResponse(content={"ok": True}, headers=NO_CACHE_HEADERS)


@router.get("/documents/{doc_id}/view")
def view_document(
    doc_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> Response:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    settings = get_settings()

    with get_tx(settings) as db:
        doc, access = _get_doc_and_access(db, valid_doc_id, current_user)
        mode, media_type = classify_view_delivery(doc["filename"], doc["content_type"])

        # G3: View-only users must NOT be able to exfiltrate raw binaries via /view
        if access == "view" and mode == "binary":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Raw binary files cannot be viewed in view-only mode; download permission required",
                headers=NO_CACHE_HEADERS,
            )

        content_row = db.fetchone("SELECT content FROM documents WHERE id = %s", (valid_doc_id,))
        assert content_row is not None
        raw_bytes = bytes(content_row["content"])

        append_audit_log(
            db,
            actor_id=current_user["id"],
            actor_email=current_user["email"],
            owner_id=str(doc["owner_id"]),
            action="view",
            document_id=valid_doc_id,
            document_title=doc["title"],
            permission=access,
            details=f"{current_user['email']} viewed '{doc['title']}' ({access})",
        )

    headers = dict(NO_CACHE_HEADERS)
    headers["Content-Disposition"] = "inline"
    if mode in {"neutralized_text", "inline_text"}:
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    elif mode == "inline_media" and media_type == "application/pdf":
        headers["Content-Security-Policy"] = "default-src 'none'; object-src 'self'"
    else:
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"

    return Response(
        content=raw_bytes,
        media_type=media_type or "application/octet-stream",
        headers=headers,
    )


@router.get("/documents/{doc_id}/download")
def download_document(
    doc_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> Response:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    settings = get_settings()

    with get_tx(settings) as db:
        doc, access = _get_doc_and_access(db, valid_doc_id, current_user)

        # G3: view-only user MUST receive 403 Forbidden on /download
        if access not in {"owner", "admin", "download"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Download permission required; view-only access cannot download",
                headers=NO_CACHE_HEADERS,
            )

        content_row = db.fetchone("SELECT content FROM documents WHERE id = %s", (valid_doc_id,))
        assert content_row is not None
        raw_bytes = bytes(content_row["content"])

        append_audit_log(
            db,
            actor_id=current_user["id"],
            actor_email=current_user["email"],
            owner_id=str(doc["owner_id"]),
            action="download",
            document_id=valid_doc_id,
            document_title=doc["title"],
            permission=access,
            details=f"{current_user['email']} downloaded '{doc['title']}' ({access})",
        )

    safe_name = sanitize_filename(doc["filename"])
    headers = dict(NO_CACHE_HEADERS)
    headers["Content-Disposition"] = f'attachment; filename="{safe_name}"'
    return Response(
        content=raw_bytes,
        media_type=doc["content_type"] or "application/octet-stream",
        headers=headers,
    )


@router.delete("/documents/{doc_id}")
def delete_document(
    doc_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    settings = get_settings()

    with get_tx(settings) as db:
        doc = _require_owner_or_admin(db, valid_doc_id, current_user)
        db.execute("DELETE FROM documents WHERE id = %s", (valid_doc_id,))
        append_audit_log(
            db,
            actor_id=current_user["id"],
            actor_email=current_user["email"],
            owner_id=str(doc["owner_id"]),
            action="delete",
            document_id=valid_doc_id,
            document_title=doc["title"],
            details=f"{current_user['email']} deleted '{doc['title']}'",
        )

    return JSONResponse(content={"ok": True}, headers=NO_CACHE_HEADERS)
