-- Scale & Performance Indexes (Idempotent)

CREATE INDEX IF NOT EXISTS idx_documents_owner_created
    ON documents(owner_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_shares_user_updated
    ON document_shares(user_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_owner_id_desc
    ON audit_logs(owner_id, id DESC);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
    ON sessions(expires_at);
