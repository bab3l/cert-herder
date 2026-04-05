-- +goose Up
ALTER TABLE cert_requests ADD COLUMN renewal_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE cert_requests ADD COLUMN sunset_at TEXT;
ALTER TABLE cert_requests ADD COLUMN renewal_lead_seconds INTEGER;
ALTER TABLE cert_requests ADD COLUMN renewal_started_at TEXT;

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

-- +goose Down
DROP INDEX IF EXISTS idx_acme_accounts_directory;
DROP TABLE IF EXISTS acme_accounts;
DROP INDEX IF EXISTS idx_issuances_request_created;
DROP TABLE IF EXISTS cert_request_issuances;

ALTER TABLE cert_requests DROP COLUMN renewal_started_at;
ALTER TABLE cert_requests DROP COLUMN renewal_lead_seconds;
ALTER TABLE cert_requests DROP COLUMN sunset_at;
ALTER TABLE cert_requests DROP COLUMN renewal_enabled;
