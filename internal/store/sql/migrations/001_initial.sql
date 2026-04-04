-- +goose Up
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
    updated_at TEXT NOT NULL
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

-- +goose Down
DROP TABLE IF EXISTS manual_certs;
DROP TABLE IF EXISTS manual_csrs;
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS cert_requests;
