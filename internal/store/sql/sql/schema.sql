CREATE TABLE cert_requests (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider_kind TEXT NOT NULL,
    acme_provider TEXT,
    custom_acme_url TEXT,
    challenge_type TEXT,
    status TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    metadata_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    renewal_enabled INTEGER NOT NULL DEFAULT 1,
    sunset_at TEXT,
    renewal_lead_seconds INTEGER,
    renewal_started_at TEXT,
    renewal_failures INTEGER NOT NULL DEFAULT 0,
    renewal_next_attempt_at TEXT
);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details_json TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE manual_csrs (
    request_id TEXT PRIMARY KEY,
    csr_pem TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE manual_certs (
    request_id TEXT PRIMARY KEY,
    cert_pem TEXT NOT NULL,
    chain_pem TEXT NOT NULL,
    key_pem TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_api_keys_key_id ON api_keys (key_id);

CREATE TABLE cert_request_issuances (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES cert_requests(id) ON DELETE CASCADE,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    leaf_pem TEXT NOT NULL,
    chain_pem TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    provider_kind TEXT NOT NULL,
    acme_provider TEXT,
    custom_acme_url TEXT,
    challenge_type TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_issuances_request_created ON cert_request_issuances (request_id, created_at DESC);

CREATE TABLE acme_accounts (
    id TEXT PRIMARY KEY,
    directory_url TEXT NOT NULL,
    eab_kid TEXT NOT NULL DEFAULT '',
    account_key_pem_enc TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (directory_url, eab_kid)
);

CREATE INDEX idx_acme_accounts_directory ON acme_accounts (directory_url);

CREATE TABLE data_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    wrapped_key TEXT NOT NULL,
    master_key_id TEXT NOT NULL,
    plaintext_removed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, version)
);

CREATE TABLE jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL,
    run_at BIGINT NOT NULL,
    locked_by TEXT NOT NULL DEFAULT '',
    locked_until BIGINT NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL,
    trace_parent TEXT NOT NULL DEFAULT '',
    baseline TEXT NOT NULL DEFAULT '',
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    finished_at BIGINT NOT NULL DEFAULT 0
);

-- At most one unfinished job per subject.
CREATE UNIQUE INDEX idx_jobs_active ON jobs (tenant_id, subject_id) WHERE state IN ('queued', 'running');
CREATE INDEX idx_jobs_state_run_at ON jobs (state, run_at);
CREATE INDEX idx_jobs_subject ON jobs (tenant_id, subject_id, created_at DESC);

-- ACME HTTP-01 answers, shared so that any replica can give them.
CREATE TABLE http01_tokens (
    token TEXT PRIMARY KEY,
    key_auth TEXT NOT NULL,
    created_at BIGINT NOT NULL
);
