# TrustVault

Secure document-sharing application built with FastAPI and PostgreSQL for the **Snovasys Fresher Hiring Challenge 2026**.

## Core Security Guarantees
- **G1 — No unauthorized access (no IDOR):** UUID document IDs, server-side authorization on every route, private PostgreSQL `BYTEA` file storage (no static uploads folder).
- **G2 — Immediate revocation:** Live database permission checks on every request + `Cache-Control: no-store, no-cache, must-revalidate, private`.
- **G3 — Permission levels enforced:** `view`-only users receive `403 Forbidden` on `/download` and cannot exfiltrate raw binaries via `/view`. Active `.html`/`.svg` files are neutralized on `/view` as `text/plain` with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`.
- **G4 — Owners only:** Only the document owner (or admin) can share, change sharing, revoke, delete, or inspect document audit trails. Public signup always forces `role = 'user'`.
- **G5 — Complete & tamper-evident audit trail:** Transactional audit writes, no cascade delete on `audit_logs`, HTTP `405` on `PUT`/`PATCH`/`DELETE`, PostgreSQL `BEFORE UPDATE OR DELETE` immutability triggers, and SHA-256 hash chaining (`prev_hash` -> `entry_hash`) with live integrity verification.

## Local Setup

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Configure environment variables (copy `.env.example` to `.env`):
   ```bash
   cp .env.example .env
   ```
   Set `DATABASE_URL` to your PostgreSQL connection string (e.g., Neon PostgreSQL). For local offline development/testing without Postgres, omit `DATABASE_URL` or use `sqlite:///./trustvault_dev.db` (keep `TRUSTVAULT_REQUIRE_POSTGRES=false`).
3. Run the server:
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```
4. Run automated security tests:
   ```bash
   pytest -v
   ```

## Deployment (Neon PostgreSQL + Render)

1. Provision a free PostgreSQL database on **Neon** (Singapore region) and copy the connection string (`sslmode=require`).
2. Create a Web Service on **Render** (Singapore region) connected to your GitHub repo:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Environment Variables:**
     - `DATABASE_URL` = Neon PostgreSQL URL
     - `TRUSTVAULT_REQUIRE_POSTGRES` = `true`
     - `COOKIE_SECURE` = `true`
3. Migrations (`migrations/001_init.sql`) run automatically and idempotently on app startup (or manually via `python -m app.migrate`).

## Scalability, SLOs & CI/CD
- **Connection Pooling & Indexes:** Uses `psycopg_pool.ConnectionPool` with automatic connection health checks and composite indexes in `migrations/002_scale_and_reliability.sql`.
- **Observability & SLOs:** Every response includes `X-Request-ID` and `X-Response-Time-Ms`; `/api/health` checks database readiness and `/api/slo` reports live availability and p50/p95/p99 latencies (see `SLO.md`).
- **Rate Limiting:** Sliding-window rate limiting protects auth and upload endpoints (`429 Too Many Requests`).
- **CI/CD:** `.github/workflows/ci.yml` runs Python/JS syntax checks, fast security tests, and full PostgreSQL 16 integration + trigger tests on every push and PR; `render.yaml` defines the multi-worker Render Web Service blueprint.
