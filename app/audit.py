"""Tamper-evident SHA-256 hash-chained audit trail."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from app.db import DBConnection

GENESIS_HASH = "0" * 64
ALLOWED_AUDIT_ACTIONS = frozenset({"login", "upload", "share", "revoke", "view", "download", "delete"})


def format_utc_iso(value: datetime | str) -> str:
    """Normalize a datetime or ISO string to canonical UTC second-precision ISO format."""
    if isinstance(value, str):
        normalized = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
    else:
        dt = value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_entry_hash(
    *,
    actor_id: str | None,
    actor_email: str,
    owner_id: str | None,
    action: str,
    document_id: str | None,
    document_title: str | None,
    target_email: str | None,
    permission: str | None,
    details: str,
    created_at_iso: str,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 digest linking this audit entry to prev_hash."""
    payload = json.dumps(
        [
            str(actor_id) if actor_id is not None else "",
            actor_email,
            str(owner_id) if owner_id is not None else "",
            action,
            str(document_id) if document_id is not None else "",
            document_title or "",
            target_email or "",
            permission or "",
            details,
            created_at_iso,
            prev_hash,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_audit_log(
    db: DBConnection,
    *,
    actor_id: str | None,
    actor_email: str,
    owner_id: str | None,
    action: str,
    document_id: str | None,
    document_title: str | None,
    target_email: str | None = None,
    permission: str | None = None,
    details: str,
) -> dict[str, Any]:
    """Append one hash-chained audit entry inside the caller's active transaction."""
    if action not in ALLOWED_AUDIT_ACTIONS:
        raise ValueError(f"Invalid audit action: {action}")

    db.acquire_audit_lock()

    last_row = db.fetchone("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
    prev_hash = last_row["entry_hash"] if last_row else GENESIS_HASH

    created_at_iso = format_utc_iso(datetime.now(timezone.utc))
    entry_hash = compute_entry_hash(
        actor_id=actor_id,
        actor_email=actor_email,
        owner_id=owner_id,
        action=action,
        document_id=document_id,
        document_title=document_title,
        target_email=target_email,
        permission=permission,
        details=details,
        created_at_iso=created_at_iso,
        prev_hash=prev_hash,
    )

    row = db.fetchone(
        """
        INSERT INTO audit_logs (
            actor_id, actor_email, owner_id, action,
            document_id, document_title, target_email, permission,
            details, created_at, prev_hash, entry_hash
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id, actor_id, actor_email, owner_id, action,
                  document_id, document_title, target_email, permission,
                  details, created_at, prev_hash, entry_hash
        """,
        (
            actor_id,
            actor_email,
            owner_id,
            action,
            document_id,
            document_title,
            target_email,
            permission,
            details,
            created_at_iso,
            prev_hash,
            entry_hash,
        ),
    )
    assert row is not None
    return serialize_audit_row(row)


def serialize_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "actor_id": str(row["actor_id"]) if row["actor_id"] is not None else None,
        "actor_email": row["actor_email"],
        "owner_id": str(row["owner_id"]) if row["owner_id"] is not None else None,
        "action": row["action"],
        "document_id": str(row["document_id"]) if row["document_id"] is not None else None,
        "document_title": row["document_title"],
        "target_email": row["target_email"],
        "permission": row["permission"],
        "details": row["details"],
        "created_at": format_utc_iso(row["created_at"]),
        "prev_hash": row["prev_hash"],
        "entry_hash": row["entry_hash"],
    }


def verify_audit_chain(db: DBConnection, batch_size: int = 500) -> dict[str, Any]:
    """Verify the entire SHA-256 hash chain from genesis to tip using keyset batching."""
    expected_prev = GENESIS_HASH
    last_id = 0
    total_entries = 0

    while True:
        rows = db.fetchall(
            """
            SELECT id, actor_id, actor_email, owner_id, action,
                   document_id, document_title, target_email, permission,
                   details, created_at, prev_hash, entry_hash
            FROM audit_logs
            WHERE id > %s
            ORDER BY id ASC
            LIMIT %s
            """,
            (last_id, batch_size),
        )
        if not rows:
            break

        for row in rows:
            total_entries += 1
            row_id = row["id"]
            last_id = row_id
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "total_entries": total_entries,
                    "broken_at_id": row_id,
                    "reason": f"prev_hash mismatch at entry {row_id}",
                }

            created_at_iso = format_utc_iso(row["created_at"])
            expected_hash = compute_entry_hash(
                actor_id=str(row["actor_id"]) if row["actor_id"] is not None else None,
                actor_email=row["actor_email"],
                owner_id=str(row["owner_id"]) if row["owner_id"] is not None else None,
                action=row["action"],
                document_id=str(row["document_id"]) if row["document_id"] is not None else None,
                document_title=row["document_title"],
                target_email=row["target_email"],
                permission=row["permission"],
                details=row["details"],
                created_at_iso=created_at_iso,
                prev_hash=row["prev_hash"],
            )
            if row["entry_hash"] != expected_hash:
                return {
                    "valid": False,
                    "total_entries": total_entries,
                    "broken_at_id": row_id,
                    "reason": f"entry_hash mismatch at entry {row_id}",
                }
            expected_prev = row["entry_hash"]

        if len(rows) < batch_size:
            break

    return {
        "valid": True,
        "total_entries": total_entries,
        "broken_at_id": None,
        "reason": None,
    }
