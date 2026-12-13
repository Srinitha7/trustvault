# TrustVault Service Level Objectives (SLOs) & Scalability Design

## 1. Service Level Objectives (SLOs)

| SLI (Indicator) | SLO Target | Measurement & Endpoint | Error Budget / Action |
|---|---|---|---|
| **API Availability** | **>= 99.9%** | `GET /api/slo` (`availability_observed_pct`), non-5xx ratio over rolling window | If availability drops below 99.9%, freeze feature deploys and investigate DB/pool/error logs via `X-Request-ID`. |
| **API Latency (p95)** | **<= 300 ms** | `GET /api/slo` (`latency_ms.p95`), `X-Response-Time-Ms` header on every response | Composite indexes (`migrations/002_scale_and_reliability.sql`) + `psycopg_pool` connection pooling keep DB roundtrips low. |
| **Database Readiness** | **100% healthy pool** | `GET /api/health` (`SELECT 1` probe + pool metrics; returns `503` if degraded) | Render health checks route traffic away from unhealthy instances automatically. |
| **Revocation Propagation** | **0 ms stale window** | Live DB permission query on every request + `Cache-Control: no-store` | No JWT/client-side permission caching; revocation is immediate across all workers. |
| **Audit Chain Integrity** | **100% unbroken** | `GET /api/audit/verify` + DB `BEFORE UPDATE OR DELETE` triggers | Keyset-batched SHA-256 verification detects any offline modification immediately. |

## 2. How TrustVault Scales Safely Under Growing Users
1. **PostgreSQL Connection Pooling (`psycopg_pool.ConnectionPool`):** Reuses pooled TLS connections to Neon PostgreSQL with automatic liveness checks (`ConnectionPool.check_connection`) instead of opening a fresh connection per HTTP request.
2. **Multi-Worker Stateless App Tier (`--workers 2`):** Because sessions (`sessions` table) and file payloads (`documents.content BYTEA`) live in PostgreSQL rather than process memory, multiple Uvicorn workers or horizontal web replicas share state seamlessly and never suffer sticky-session revocation drift.
3. **Bounded Queries & Composite Indexes:** `GET /api/documents` and `GET /api/audit` enforce `limit`/`offset` pagination backed by composite indexes (`(owner_id, created_at DESC)`, `(user_id, updated_at DESC)`, `(owner_id, id DESC)`), and `verify_audit_chain` streams rows in keyset batches of 500.
4. **Opportunistic Session Pruning:** Expired rows in `sessions` are pruned using the `idx_sessions_expires_at` index during login.
5. **Sliding-Window Rate Limiting & Exception Isolation:** Protects auth (`/signup`, `/login`) and uploads against brute-force or burst floods (`429 Too Many Requests` + `Retry-After`) and traps unexpected exceptions with structured `500` JSON + `X-Request-ID` tracing.
