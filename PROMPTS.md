# TrustVault — AI Prompt & Engineering Log (`PROMPTS.md`)

This log documents how AI tools were used while building **TrustVault** for the Snovasys Fresher Hiring Challenge 2026, including real mistakes, insecure defaults, and edge cases caught and corrected during development.

---

## Entry 1 — Stack & Environment Verification
- **Context:** Checked local environment (`Node v22.16.0`, `Python 3.12.4`, `Git 2.52.0`) and confirmed no local PostgreSQL binary (`psql` / `docker`) was installed on the machine.
- **Choice Made:** Selected **Python (FastAPI + PostgreSQL via `psycopg` + vanilla HTML/CSS/JS)** as a single-service architecture with zero frontend build step, storing uploaded documents privately in PostgreSQL `BYTEA` rather than disk.
- **Catch & Fix:** Because no local Postgres server is running on the development laptop before Neon is provisioned, we designed `app/db.py` to support PostgreSQL (`psycopg`) as the primary production engine (with `TRUSTVAULT_REQUIRE_POSTGRES=true` on Render so production can never accidentally fall back) plus an explicit SQLite compatibility layer (`sqlite:///`) for offline local `pytest` verification—implementing matching `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers in both dialects.

*(Updated incrementally at each milestone.)*

## Entry 2 — Schema, Immutability Triggers & Audit Hash Chain
- **Catches & Fixes:**
  1. **No cascade delete on `audit_logs` (G5):** An early instinct when adding `document_id` to `audit_logs` is to add `REFERENCES documents(id) ON DELETE CASCADE`. That would silently wipe a document's entire history when deleted. We omitted the foreign key cascade and stored both `document_title` and `owner_id` on `audit_logs` so historical audit entries survive document deletion and remain strictly scoped to the original owner or admin.
  2. **Hash-chain stability across DB dialects:** PostgreSQL `TIMESTAMPTZ` and SQLite `TEXT` can differ on sub-second precision and timezone formatting. We normalized timestamps to UTC second-precision ISO strings (`YYYY-MM-DDTHH:MM:SSZ`) and serialized the hashed fields using canonical `json.dumps([...])` instead of pipe-delimited concatenation so special characters in filenames/details cannot cause hash ambiguity.
  3. **Concurrency protection:** Added `pg_advisory_xact_lock` inside `append_audit_log` for PostgreSQL so simultaneous actions serialize their `prev_hash -> entry_hash` chain without forking.

## Entry 3 — Auth, Private Storage, and Hard Gates G1–G5
- **Catches & Fixes:**
  1. **Raw binary exfiltration via `/view` (G3):** If `/view` naively streams `application/octet-stream` or `.zip`/`.bin` bytes to a `view`-only user, the user can save the response from the network tab and bypass `/download` returning `403`. We added `classify_view_delivery` so `view`-only users receive `403 Forbidden` when requesting `/view` on non-previewable binary files, while active `.html`/`.htm`/`.svg`/`.xml` files are neutralized to `text/plain; charset=utf-8` with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`.
  2. **Session token storage:** Instead of storing raw session tokens in PostgreSQL `sessions`, only the SHA-256 hash (`token_hash`) is persisted in the DB while the raw random token lives only in an `HttpOnly`, `SameSite=Lax` cookie.
  3. **Deleted-document audit scoping (G4 + G5):** Because audit logs survive document deletion, `GET /api/documents/{doc_id}/audit` falls back to `audit_logs.owner_id` when the document row no longer exists—preventing strangers from reading a deleted document's audit trail while letting the original owner inspect it.

## Entry 4 — Security Test Suite, Threat Model & Code Cleanup
- **Catches & Fixes:**
  1. Added automated tests for **permission downgrade (`download` -> `view`)** and **malformed UUIDs (`400` instead of `500`)** in `tests/test_security.py`.
  2. Removed an unused helper function spotted during diff review (`_signup_client`).
  3. Verified all 11 security tests pass locally (`python -m pytest -v`) covering G1–G5, logout invalidation, XSS/binary neutralization, path traversal, DB immutability triggers, and SHA-256 tamper detection.

## Entry 5 — Scalability, Connection Pooling, SLOs & CI/CD
- **Catches & Fixes:**
  1. **Per-request Postgres connection overhead:** Replaced raw `psycopg.connect(...)` per transaction with `psycopg_pool.ConnectionPool` (`min_size=1, max_size=10`, `ConnectionPool.check_connection`) so serverless Neon idle drops auto-heal and concurrent requests reuse pooled TLS connections.
  2. **Unbounded audit verification & list queries:** Upgraded `verify_audit_chain` to use keyset-paginated batches (`LIMIT 500`) and added `limit`/`offset` pagination + composite indexes (`migrations/002_scale_and_reliability.sql`).
  3. **Abuse & SLO protection:** Added sliding-window rate limiting (`429` + `Retry-After`) on auth/upload routes, expired session pruning on login, structured exception handling with `X-Request-ID`, live `/api/health` + `/api/slo` endpoints (`SLO.md`), `render.yaml`, and a GitHub Actions CI/CD workflow (`.github/workflows/ci.yml`) running tests against both SQLite and real PostgreSQL 16.

## Entry 6 — Multi-Worker Startup Migration Lock
- **Catch & Fix:** Running `--workers 2` on Render causes two Uvicorn workers to execute `init_db()` simultaneously on boot, which can trigger PostgreSQL catalog race errors on `CREATE OR REPLACE FUNCTION` / `CREATE TABLE IF NOT EXISTS`. Added `pg_advisory_lock(884422)` around migration execution in `app/db.py` and chained `python -m app.migrate &&` in `render.yaml`.
