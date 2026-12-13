"""Automated security & functional test suite covering TrustVault requirements and Hard Gates G1-G5."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Iterator

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.audit import verify_audit_chain
from app.config import get_settings
from app.db import close_pg_pool, get_tx, init_db
from app.main import create_app
from app.observability import slo_metrics
from app.rate_limit import rate_limiter


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    rate_limiter.reset()
    slo_metrics.reset()
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    if pg_url:
        monkeypatch.setenv("DATABASE_URL", pg_url)
        monkeypatch.setenv("TRUSTVAULT_REQUIRE_POSTGRES", "true")
        with psycopg.connect(pg_url) as conn:
            with conn.cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS document_shares, documents, sessions, users CASCADE")
                cur.execute("DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs")
                cur.execute("DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs")
                cur.execute("DROP TABLE IF EXISTS audit_logs CASCADE")
            conn.commit()
    else:
        db_file = tmp_path / "test_trustvault.db"
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
        monkeypatch.setenv("TRUSTVAULT_REQUIRE_POSTGRES", "false")

    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    init_db(get_settings())
    app = create_app()
    with TestClient(app) as tc:
        yield tc
    close_pg_pool()


def test_signup_enforces_password_min_length_and_forces_user_role(client: TestClient) -> None:
    short = client.post(
        "/api/auth/signup",
        json={"email": "short@example.com", "password": "12345"},
    )
    assert short.status_code in {400, 422}

    # G4: Attempting to pass role='admin' during signup MUST be ignored
    res = client.post(
        "/api/auth/signup",
        json={"email": "alice@example.com", "password": "Password1!", "role": "admin"},
    )
    assert res.status_code == 201
    user = res.json()["user"]
    assert user["role"] == "user"


def test_session_cookie_flags_and_logout_invalidation(client: TestClient) -> None:
    res = client.post(
        "/api/auth/signup",
        json={"email": "alice@example.com", "password": "Password1!"},
    )
    assert res.status_code == 201
    set_cookie = res.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie

    saved_cookie = res.cookies.get("trustvault_session")
    assert saved_cookie

    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    # Reusing the logged-out session cookie must still fail
    client.cookies.set("trustvault_session", saved_cookie)
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/documents").status_code == 401


def test_filename_path_traversal_and_size_limit(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})

    res = client.post(
        "/api/documents",
        files={"file": ("../../etc/passwd", b"not-real-passwd", "text/plain")},
    )
    assert res.status_code == 201
    doc = res.json()["document"]
    assert "/" not in doc["filename"]
    assert "\\" not in doc["filename"]
    assert ".." not in doc["filename"]
    assert doc["filename"] == "passwd"

    empty = client.post(
        "/api/documents",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty.status_code == 400

    oversized = client.post(
        "/api/documents",
        files={"file": ("big.bin", b"A" * (10 * 1024 * 1024 + 1), "application/octet-stream")},
    )
    assert oversized.status_code == 413


def test_g1_unauthenticated_and_unshared_user_blocked(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    up = client.post(
        "/api/documents",
        files={"file": ("secret.txt", b"top secret plan", "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["document"]["id"]

    # Anonymous client
    anon = TestClient(create_app())
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/view").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/audit").status_code == 401

    # Unshared registered user Bob
    bob = TestClient(create_app())
    bob.post("/api/auth/signup", json={"email": "bob@example.com", "password": "Password1!"})
    assert bob.get("/api/documents").json()["shared_with_me"] == []
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403


def test_g2_immediate_revocation_and_cache_headers(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    doc_id = client.post(
        "/api/documents",
        files={"file": ("contract.txt", b"confidential contract", "text/plain")},
    ).json()["document"]["id"]

    bob = TestClient(create_app())
    bob_user = bob.post(
        "/api/auth/signup",
        json={"email": "bob@example.com", "password": "Password1!"},
    ).json()["user"]

    share_res = client.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@example.com", "permission": "download"},
    )
    assert share_res.status_code == 200

    view_res = bob.get(f"/api/documents/{doc_id}/view")
    assert view_res.status_code == 200
    assert view_res.headers["cache-control"] == "no-store, no-cache, must-revalidate, private"

    dl_res = bob.get(f"/api/documents/{doc_id}/download")
    assert dl_res.status_code == 200
    assert dl_res.headers["cache-control"] == "no-store, no-cache, must-revalidate, private"
    assert dl_res.content == b"confidential contract"

    # Revoke immediately
    rev = client.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}")
    assert rev.status_code == 200

    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403


def test_g3_view_only_cannot_download_or_exfiltrate_binary(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    txt_id = client.post(
        "/api/documents",
        files={"file": ("notes.txt", b"read only notes", "text/plain")},
    ).json()["document"]["id"]
    bin_id = client.post(
        "/api/documents",
        files={"file": ("archive.zip", b"PK\x03\x04binarypayload", "application/zip")},
    ).json()["document"]["id"]

    bob = TestClient(create_app())
    bob.post("/api/auth/signup", json={"email": "bob@example.com", "password": "Password1!"})

    client.post(f"/api/documents/{txt_id}/share", json={"email": "bob@example.com", "permission": "view"})
    client.post(f"/api/documents/{bin_id}/share", json={"email": "bob@example.com", "permission": "view"})

    # View text succeeds; download is strictly 403
    assert bob.get(f"/api/documents/{txt_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{txt_id}/download").status_code == 403

    # Raw binary cannot be exfiltrated via /view or /download in view-only mode
    assert bob.get(f"/api/documents/{bin_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{bin_id}/download").status_code == 403

    # Upgrade binary to download -> succeeds
    client.post(f"/api/documents/{bin_id}/share", json={"email": "bob@example.com", "permission": "download"})
    assert bob.get(f"/api/documents/{bin_id}/download").status_code == 200


def test_g3_active_html_and_svg_neutralized_on_view(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})

    for fname, body, ctype in [
        ("payload.html", b"<script>alert('xss')</script>", "text/html"),
        ("vector.svg", b"<svg onload='alert(1)'></svg>", "image/svg+xml"),
    ]:
        doc_id = client.post(
            "/api/documents",
            files={"file": (fname, body, ctype)},
        ).json()["document"]["id"]

        res = client.get(f"/api/documents/{doc_id}/view")
        assert res.status_code == 200
        assert res.headers["content-type"].startswith("text/plain")
        assert res.headers["content-security-policy"] == "default-src 'none'; sandbox"
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["content-disposition"] == "inline"


def test_g4_non_owner_cannot_share_revoke_delete_or_read_audit(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    doc_id = client.post(
        "/api/documents",
        files={"file": ("budget.txt", b"budget 2026", "text/plain")},
    ).json()["document"]["id"]

    bob = TestClient(create_app())
    bob_id = bob.post("/api/auth/signup", json={"email": "bob@example.com", "password": "Password1!"}).json()["user"]["id"]

    carol = TestClient(create_app())
    carol.post("/api/auth/signup", json={"email": "carol@example.com", "password": "Password1!"})

    # Grant Bob full download permission (still NOT owner!)
    client.post(f"/api/documents/{doc_id}/share", json={"email": "bob@example.com", "permission": "download"})

    assert bob.post(f"/api/documents/{doc_id}/share", json={"email": "carol@example.com", "permission": "view"}).status_code == 403
    assert bob.delete(f"/api/documents/{doc_id}/shares/{bob_id}").status_code == 403
    assert bob.post(f"/api/documents/{doc_id}/revoke", json={"email": "bob@example.com"}).status_code == 403
    assert bob.delete(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403


def test_g5_audit_trail_completeness_and_survives_delete(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    # Explicit login to generate 'login' audit event
    assert client.post("/api/auth/login", json={"email": "alice@example.com", "password": "Password1!"}).status_code == 200

    bob = TestClient(create_app())
    bob_id = bob.post("/api/auth/signup", json={"email": "bob@example.com", "password": "Password1!"}).json()["user"]["id"]

    doc_id = client.post(
        "/api/documents",
        files={"file": ("audit_me.txt", b"hello audit", "text/plain")},
    ).json()["document"]["id"]

    client.post(f"/api/documents/{doc_id}/share", json={"email": "bob@example.com", "permission": "download"})
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200
    assert client.delete(f"/api/documents/{doc_id}/shares/{bob_id}").status_code == 200
    assert client.delete(f"/api/documents/{doc_id}").status_code == 200

    # Document is deleted, yet its audit trail remains complete and owner-only
    doc_audit = client.get(f"/api/documents/{doc_id}/audit")
    assert doc_audit.status_code == 200
    actions = [e["action"] for e in doc_audit.json()["entries"]]
    assert actions == ["delete", "revoke", "download", "view", "share", "upload"]

    # Bob still cannot read deleted document's audit log (G4)
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403

    # Full owner audit log also includes login
    all_audit = client.get("/api/audit")
    assert all_audit.status_code == 200
    all_actions = {e["action"] for e in all_audit.json()["entries"]}
    assert {"login", "upload", "share", "view", "download", "revoke", "delete"}.issubset(all_actions)
    assert all_audit.json()["integrity"]["valid"] is True


def test_g5_audit_http_mutations_blocked_and_tamper_detection(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    client.post("/api/auth/login", json={"email": "alice@example.com", "password": "Password1!"})
    doc_id = client.post(
        "/api/documents",
        files={"file": ("immutable.txt", b"immutable", "text/plain")},
    ).json()["document"]["id"]

    for method in ("PUT", "PATCH", "DELETE"):
        assert client.request(method, "/api/audit").status_code == 405
        assert client.request(method, "/api/audit/1").status_code == 405
        assert client.request(method, f"/api/documents/{doc_id}/audit").status_code == 405

    verify_res = client.get("/api/audit/verify")
    assert verify_res.status_code == 200
    assert verify_res.json()["integrity"]["valid"] is True

    # Database trigger blocks UPDATE and DELETE directly at the DB layer
    settings = get_settings()
    with get_tx(settings) as db:
        with pytest.raises(Exception, match="append-only"):
            db.execute("UPDATE audit_logs SET details = 'tampered' WHERE id = 1")
        with pytest.raises(Exception, match="append-only"):
            db.execute("DELETE FROM audit_logs WHERE id = 1")

    # Simulate an offline superuser dropping triggers and tampering a row -> verify_audit_chain catches it
    db_url = os.environ["DATABASE_URL"]
    if db_url.startswith("postgresql://"):
        with psycopg.connect(db_url) as raw_pg:
            with raw_pg.cursor() as cur:
                cur.execute("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_no_update")
                cur.execute("UPDATE audit_logs SET details = 'forged entry' WHERE id = 1")
            raw_pg.commit()
    else:
        db_path = db_url.replace("sqlite:///", "")
        raw_conn = sqlite3.connect(db_path)
        raw_conn.execute("DROP TRIGGER trg_audit_logs_no_update")
        raw_conn.execute("UPDATE audit_logs SET details = 'forged entry' WHERE id = 1")
        raw_conn.commit()
        raw_conn.close()

    with get_tx(settings) as db:
        tamper_check = verify_audit_chain(db)
        assert tamper_check["valid"] is False
        assert tamper_check["broken_at_id"] == 1


def test_g2_permission_downgrade_and_invalid_uuid_rejected(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    doc_id = client.post(
        "/api/documents",
        files={"file": ("report.txt", b"quarterly report", "text/plain")},
    ).json()["document"]["id"]

    bob = TestClient(create_app())
    bob.post("/api/auth/signup", json={"email": "bob@example.com", "password": "Password1!"})

    # Grant download first, then immediately downgrade to view
    assert client.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@example.com", "permission": "download"},
    ).status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200

    assert client.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@example.com", "permission": "view"},
    ).status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200

    # Malformed UUID never causes a 500 server error
    assert bob.get("/api/documents/not-a-valid-uuid/view").status_code == 400


def test_dashboard_telemetry_and_isolation(client: TestClient) -> None:
    client.post(
        "/api/auth/signup",
        json={"email": "alice@example.com", "password": "Password1!", "full_name": "Alice"},
    )
    client.post(
        "/api/documents",
        files={"file": ("private.txt", b"12345", "text/plain")},
    )
    shared_doc_id = client.post(
        "/api/documents",
        files={"file": ("shared.txt", b"1234567890", "text/plain")},
    ).json()["document"]["id"]

    bob = TestClient(create_app())
    bob.post(
        "/api/auth/signup",
        json={"email": "bob@example.com", "password": "Password1!", "full_name": "Bob"},
    )
    client.post(
        f"/api/documents/{shared_doc_id}/share",
        json={"email": "bob@example.com", "permission": "view"},
    )

    alice_dash = client.get("/api/dashboard").json()
    assert alice_dash["counts"]["owned"] == 2
    assert alice_dash["counts"]["private_owned"] == 1
    assert alice_dash["counts"]["outgoing_shares"] == 1
    assert alice_dash["counts"]["outgoing_view_shares"] == 1
    assert alice_dash["counts"]["outgoing_download_shares"] == 0
    assert alice_dash["counts"]["storage_bytes"] == 15
    assert alice_dash["integrity"]["valid"] is True
    assert len(alice_dash["recent_activity"]) >= 3

    bob_dash = bob.get("/api/dashboard").json()
    assert bob_dash["counts"]["owned"] == 0
    assert bob_dash["counts"]["shared_with_me"] == 1
    assert len(bob_dash["incoming_shares"]) == 1
    # Bob's dashboard recent_activity must NOT include Alice's private upload
    assert all("private.txt" not in e["details"] for e in bob_dash["recent_activity"])


def test_slo_and_health_endpoints(client: TestClient) -> None:
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["database"]["healthy"] is True
    assert "x-request-id" in health.headers
    assert "x-response-time-ms" in health.headers

    slo = client.get("/api/slo")
    assert slo.status_code == 200
    body = slo.json()
    assert body["slos"]["availability_target_pct"] == 99.9
    assert body["slos"]["availability_observed_pct"] == 100.0
    assert body["slos"]["p95_latency_target_ms"] == 300.0
    assert body["requests"]["errors_5xx"] == 0


def test_rate_limiting_protects_auth_and_uploads(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MIN", "3")
    rate_limiter.reset()

    for idx in range(3):
        res = client.post(
            "/api/auth/login",
            json={"email": f"missing{idx}@example.com", "password": "wrong"},
        )
        assert res.status_code == 401

    blocked = client.post(
        "/api/auth/login",
        json={"email": "missing4@example.com", "password": "wrong"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1


def test_pagination_bounds_for_documents_and_audit(client: TestClient) -> None:
    client.post("/api/auth/signup", json={"email": "alice@example.com", "password": "Password1!"})
    for idx in range(3):
        res = client.post(
            "/api/documents",
            files={"file": (f"doc{idx}.txt", f"payload-{idx}".encode(), "text/plain")},
        )
        assert res.status_code == 201

    page1 = client.get("/api/documents?limit=2&offset=0").json()
    page2 = client.get("/api/documents?limit=2&offset=2").json()
    assert len(page1["owned"]) == 2
    assert len(page2["owned"]) == 1

    audit_page = client.get("/api/audit?limit=2&offset=0").json()
    assert len(audit_page["entries"]) == 2
