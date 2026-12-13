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
