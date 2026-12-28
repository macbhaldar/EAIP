-- =============================================================================
-- EAIP schema (PostgreSQL 16 + pgvector)
-- Applied once on first container start. Demo mode runs on in-memory repos;
-- this schema backs the production repositories.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS vector;

-- identity ---
CREATE TABLE IF NOT EXISTS users (
    id                TEXT PRIMARY KEY,
    username          TEXT NOT NULL UNIQUE,
    password_hash     TEXT NOT NULL,
    display_name      TEXT NOT NULL,
    roles             TEXT[] NOT NULL,
    tenant            TEXT NOT NULL DEFAULT 'default',
    scope_customer_ids TEXT[] NOT NULL DEFAULT '{}',
    disabled          BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
    );

-- audit trail --
CREATE TABLE IF NOT EXISTS audit_events (
    id             TEXT PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor          TEXT NOT NULL,
    action         TEXT NOT NULL,
    resource       TEXT NOT NULL,
    resource_id    TEXT,
    outcome        TEXT NOT NULL,                 -- success | denied | error
    details        JSONB NOT NULL DEFAULT '{}',
    correlation_id TEXT);
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_events (ts DESC);
CREATE INDEX IF NOT EXISTS ix_audit_actor ON audit_events (actor, ts DESC);
CREATE INDEX IF NOT EXISTS ix_audit_resource ON audit_events (resource, resource_id);

-- LLM usage / costs --
CREATE TABLE IF NOT EXISTS usage_events (
    id             TEXT PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    tenant         TEXT NOT NULL DEFAULT 'default',
    service        TEXT NOT NULL,
    model          TEXT NOT NULL,
    provider       TEXT NOT NULL,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cost_usd       NUMERIC(12, 6) NOT NULL DEFAULT 0,
    latency_ms     INTEGER,
    correlation_id TEXT
    );
CREATE INDEX IF NOT EXISTS ix_usage_ts ON usage_events (ts DESC);

-- RAG --
CREATE TABLE IF NOT EXISTS policy_documents (
    id           TEXT PRIMARY KEY,
    collection   TEXT NOT NULL,
    title        TEXT NOT NULL,
    version      INTEGER NOT NULL DEFAULT 1,
    source_uri   TEXT,
    status       TEXT NOT NULL DEFAULT 'active',  -- active | retired
    content_hash TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at   TIMESTAMPTZ
    );
CREATE INDEX IF NOT EXISTS ix_policy_docs_collection ON policy_documents (collection, status);

CREATE TABLE IF NOT EXISTS document_chunks (
    id          TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES policy_documents(id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    text        TEXT NOT NULL,
    tokens      INTEGER NOT NULL,
    embedding   vector(256) NOT NULL,
    tsv         tsvector NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}',
    UNIQUE (document_id, seq));
CREATE INDEX IF NOT EXISTS ix_chunks_doc ON document_chunks (document_id);
CREATE INDEX IF NOT EXISTS ix_chunks_tsv ON document_chunks USING GIN (tsv);
-- ANN index for pgvector (HNSW):
CREATE INDEX IF NOT EXISTS ix_chunks_embedding ON document_chunks USING hnsw (embedding vector_cosine_ops);

-- agents --
CREATE TABLE IF NOT EXISTS agent_runs (
    id                TEXT PRIMARY KEY,
    agent_type        TEXT NOT NULL,
    status            TEXT NOT NULL,              -- queued|planning|running|awaiting_approval|completed|failed|rejected
    principal         TEXT NOT NULL,
    tenant            TEXT NOT NULL DEFAULT 'default',
    input             JSONB NOT NULL,
    plan              JSONB,
    trace             JSONB NOT NULL DEFAULT '[]',
    result            JSONB,
    risk_score        NUMERIC(5, 4),
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    error             TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_runs_status ON agent_runs (status, updated_at DESC);

-- multimodal --
CREATE TABLE IF NOT EXISTS kyc_documents (
    id          TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    doc_type    TEXT NOT NULL,                    -- passport | national_id | utility_bill | bank_statement | ...
    filename    TEXT NOT NULL,
    storage_key TEXT,
    status      TEXT NOT NULL DEFAULT 'received', -- received|ocr_done|extracted|validated|failed
    extracted   JSONB,
    flags       JSONB NOT NULL DEFAULT '[]',
    checks      JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS ix_kyc_customer ON kyc_documents (customer_id, created_at DESC);

-- model registry --
CREATE TABLE IF NOT EXISTS model_registry (
    name        TEXT PRIMARY KEY,
    model_type  TEXT NOT NULL,                    -- risk_model | prompt | rag_index | agent
    owner       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now());

CREATE TABLE IF NOT EXISTS model_versions (
    id           TEXT PRIMARY KEY,
    model_name   TEXT NOT NULL REFERENCES model_registry(name),
    version      TEXT NOT NULL,
    artifact_uri TEXT NOT NULL,
    stage        TEXT NOT NULL DEFAULT 'development', -- development|staging|production|archived
    params       JSONB NOT NULL DEFAULT '{}',
    data_hash    TEXT,
    git_sha      TEXT,
    metrics      JSONB NOT NULL DEFAULT '{}',
    lineage      JSONB NOT NULL DEFAULT '{}',
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (model_name, version));

CREATE TABLE IF NOT EXISTS registry_approvals (
    id         TEXT PRIMARY KEY,
    version_id TEXT NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
    approver   TEXT NOT NULL,
    decision   TEXT NOT NULL,                     -- approved | rejected
    comment    TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (version_id, approver));

-- evaluations --
CREATE TABLE IF NOT EXISTS eval_runs (
    id              TEXT PRIMARY KEY,
    dataset         TEXT NOT NULL,
    config          JSONB NOT NULL DEFAULT '{}',
    scores          JSONB NOT NULL,
    passed          BOOLEAN NOT NULL,
    baseline_run_id TEXT,
    created_by      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS ix_eval_runs_dataset ON eval_runs (dataset, created_at DESC);

-- drift --
CREATE TABLE IF NOT EXISTS drift_observations (
    id           TEXT PRIMARY KEY,
    model_name   TEXT NOT NULL,
    feature      TEXT NOT NULL,
    psi          NUMERIC(10, 6) NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    window_end   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (model_name, feature, window_end));

-- prompts --
CREATE TABLE IF NOT EXISTS prompts (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    version    INTEGER NOT NULL,
    template   TEXT NOT NULL,
    schema     JSONB,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (name, version)
);

-- approvals --
-- Generic HITL queue used by agents service:
CREATE TABLE IF NOT EXISTS approval_requests (
    id         TEXT PRIMARY KEY,
    run_id     TEXT NOT NULL,
    action     TEXT NOT NULL,
    payload    JSONB NOT NULL DEFAULT '{}',
    rationale  TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'pending',   -- pending|approved|rejected|expired
    decided_by TEXT,
    decided_at TIMESTAMPTZ,
    comment    TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
