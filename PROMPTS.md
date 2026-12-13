# TrustVault — AI Prompt & Engineering Log (`PROMPTS.md`)

This log documents how AI tools were used while building **TrustVault** for the Snovasys Fresher Hiring Challenge 2026, including real mistakes, insecure defaults, and edge cases caught and corrected during development.

---

## Entry 1 — Stack & Environment Verification
- **Context:** Checked local environment (`Node v22.16.0`, `Python 3.12.4`, `Git 2.52.0`) and confirmed no local PostgreSQL binary (`psql` / `docker`) was installed on the machine.
- **Choice Made:** Selected **Python (FastAPI + PostgreSQL via `psycopg` + vanilla HTML/CSS/JS)** as a single-service architecture with zero frontend build step, storing uploaded documents privately in PostgreSQL `BYTEA` rather than disk.
- **Catch & Fix:** Because no local Postgres server is running on the development laptop before Neon is provisioned, we designed `app/db.py` to support PostgreSQL (`psycopg`) as the primary production engine (with `TRUSTVAULT_REQUIRE_POSTGRES=true` on Render so production can never accidentally fall back) plus an explicit SQLite compatibility layer (`sqlite:///`) for offline local `pytest` verification—implementing matching `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers in both dialects.

*(Updated incrementally at each milestone.)*
