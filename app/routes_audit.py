"""Audit trail read & integrity verification routes (append-only; mutations blocked with 405)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse

from app.audit import serialize_audit_row, verify_audit_chain
from app.config import get_settings
from app.db import get_tx
from app.security import NO_CACHE_HEADERS, get_current_user, parse_uuid

router = APIRouter(prefix="/api", tags=["audit"])


@router.get("/audit")
def get_audit_trail(
    action: str | None = Query(default=None),
    document_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    settings = get_settings()
    valid_doc_id = parse_uuid(document_id, "document ID") if document_id else None

    with get_tx(settings) as db:
        if valid_doc_id is not None and current_user["role"] != "admin":
            doc = db.fetchone("SELECT owner_id FROM documents WHERE id = %s", (valid_doc_id,))
            owner_id: str | None = str(doc["owner_id"]) if doc else None
            if owner_id is None:
                hist = db.fetchone(
                    "SELECT owner_id FROM audit_logs WHERE document_id = %s AND owner_id IS NOT NULL LIMIT 1",
                    (valid_doc_id,),
                )
                owner_id = str(hist["owner_id"]) if hist else None
            if owner_id is None:
                raise HTTPException(status_code=404, detail="Document audit history not found", headers=NO_CACHE_HEADERS)
            if owner_id != current_user["id"]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Only the document owner or an admin can view its audit log",
                    headers=NO_CACHE_HEADERS,
                )

        clauses: list[str] = []
        params: list[Any] = []
        if current_user["role"] != "admin":
            clauses.append("(owner_id = %s OR (document_id IS NULL AND actor_id = %s))")
            params.extend([current_user["id"], current_user["id"]])
        if action:
            clauses.append("action = %s")
            params.append(action.strip().lower())
        if valid_doc_id:
            clauses.append("document_id = %s")
            params.append(valid_doc_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = db.fetchall(
            f"""
            SELECT id, actor_id, actor_email, owner_id, action,
                   document_id, document_title, target_email, permission,
                   details, created_at, prev_hash, entry_hash
            FROM audit_logs
            {where_sql}
            ORDER BY id DESC
            LIMIT %s OFFSET %s
            """,
            tuple([*params, limit, offset]),
        )
        integrity = verify_audit_chain(db)

    return JSONResponse(
        content={
            "entries": [serialize_audit_row(r) for r in rows],
            "integrity": integrity,
        },
        headers=NO_CACHE_HEADERS,
    )


@router.get("/documents/{doc_id}/audit")
def get_document_audit(
    doc_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    valid_doc_id = parse_uuid(doc_id, "document ID")
    settings = get_settings()

    with get_tx(settings) as db:
        doc = db.fetchone("SELECT owner_id FROM documents WHERE id = %s", (valid_doc_id,))
        owner_id: str | None = str(doc["owner_id"]) if doc else None
        if owner_id is None:
            hist = db.fetchone(
                "SELECT owner_id FROM audit_logs WHERE document_id = %s AND owner_id IS NOT NULL LIMIT 1",
                (valid_doc_id,),
            )
            owner_id = str(hist["owner_id"]) if hist else None

        if owner_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Document not found",
                headers=NO_CACHE_HEADERS,
            )

        if current_user["role"] != "admin" and owner_id != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the document owner or an admin can inspect this audit log",
                headers=NO_CACHE_HEADERS,
            )

        rows = db.fetchall(
            """
            SELECT id, actor_id, actor_email, owner_id, action,
                   document_id, document_title, target_email, permission,
                   details, created_at, prev_hash, entry_hash
            FROM audit_logs
            WHERE document_id = %s
            ORDER BY id DESC
            """,
            (valid_doc_id,),
        )
        integrity = verify_audit_chain(db)

    return JSONResponse(
        content={
            "entries": [serialize_audit_row(r) for r in rows],
            "integrity": integrity,
        },
        headers=NO_CACHE_HEADERS,
    )


@router.get("/audit/verify")
def verify_audit(current_user: dict[str, Any] = Depends(get_current_user)) -> JSONResponse:
    settings = get_settings()
    with get_tx(settings) as db:
        integrity = verify_audit_chain(db)
    return JSONResponse(content={"integrity": integrity}, headers=NO_CACHE_HEADERS)


@router.api_route("/audit", methods=["PUT", "PATCH", "DELETE"])
@router.api_route("/audit/{entry_id}", methods=["PUT", "PATCH", "DELETE"])
@router.api_route("/documents/{doc_id}/audit", methods=["PUT", "PATCH", "DELETE"])
def reject_audit_mutations() -> JSONResponse:
    headers = dict(NO_CACHE_HEADERS)
    headers["Allow"] = "GET"
    return JSONResponse(
        status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
        content={"detail": "Audit trail is append-only; modification or deletion is forbidden"},
        headers=headers,
    )
