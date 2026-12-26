-- +goose Up
-- Adds tenants and the objects that belong to them. Existing rows move to the 'default' tenant.
-- Tables are rebuilt because SQLite cannot add foreign keys to an existing one. Row IDs must not
-- change: encrypted values are bound to them.

DROP INDEX idx_api_keys_key_id;
DROP INDEX idx_issuances_request_created;
DROP INDEX idx_acme_accounts_directory;
DROP INDEX idx_jobs_active;
DROP INDEX idx_jobs_state_run_at;
DROP INDEX idx_jobs_subject;

CREATE TABLE tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL
);
INSERT INTO tenants (id, name, created_at) VALUES ('default', 'default', 0);

CREATE TABLE profiles (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    usage TEXT NOT NULL,
    key_type TEXT NOT NULL,
    lifetime_seconds INTEGER,
    renewal_lead_seconds INTEGER,
    reuse_key INTEGER NOT NULL,
    name_patterns_json TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

-- secrets is a JSON object, encrypted as a whole; empty if there are none. The same holds for destinations.
CREATE TABLE issuers (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    config_json TEXT NOT NULL,
    secrets TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE dns_zones (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    provider TEXT NOT NULL,
    domain TEXT NOT NULL,
    hosted_zone_id TEXT NOT NULL,
    region TEXT NOT NULL,
    role_arn TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, domain)
);

CREATE TABLE destinations (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    config_json TEXT NOT NULL,
    secrets TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE consumers (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    name_patterns_json TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE consumer_profiles (
    tenant_id TEXT NOT NULL,
    consumer_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, consumer_id, profile_id),
    FOREIGN KEY (tenant_id, consumer_id) REFERENCES consumers (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles (tenant_id, id)
);

CREATE TABLE consumer_issuers (
    tenant_id TEXT NOT NULL,
    consumer_id TEXT NOT NULL,
    issuer_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, consumer_id, issuer_id),
    FOREIGN KEY (tenant_id, consumer_id) REFERENCES consumers (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, issuer_id) REFERENCES issuers (tenant_id, id)
);

CREATE TABLE credentials (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'consumer')),
    consumer_id TEXT,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, consumer_id) REFERENCES consumers (tenant_id, id),
    CHECK ((role = 'consumer') = (consumer_id IS NOT NULL))
);
INSERT INTO credentials SELECT
    'default', id, name, key_id, secret_hash, 'admin', NULL, expires_at, revoked_at, created_at
FROM api_keys;

-- Keys from CERT_HERDER_API_BOOTSTRAP_JSON that were created once, so that one deleted since stays deleted.
CREATE TABLE bootstrapped_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    key_id TEXT PRIMARY KEY
);

CREATE TABLE certificates (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    name_conflict TEXT NOT NULL DEFAULT '',
    provider_kind TEXT NOT NULL,
    acme_provider TEXT,
    custom_acme_url TEXT,
    challenge_type TEXT,
    status TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    metadata_json TEXT,
    consumer_id TEXT,
    profile_id TEXT,
    issuer_id TEXT,
    source TEXT NOT NULL,
    key_exposed INTEGER NOT NULL,
    renewal_enabled INTEGER NOT NULL,
    sunset_at TEXT,
    renewal_lead_seconds INTEGER,
    renewal_started_at TEXT,
    renewal_failures INTEGER NOT NULL DEFAULT 0,
    renewal_next_attempt_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, consumer_id) REFERENCES consumers (tenant_id, id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES profiles (tenant_id, id),
    FOREIGN KEY (tenant_id, issuer_id) REFERENCES issuers (tenant_id, id)
);
INSERT INTO certificates SELECT
    'default', id, name,
    CASE WHEN ROW_NUMBER() OVER (PARTITION BY name ORDER BY created_at, id) = 1 THEN '' ELSE id END, provider_kind, acme_provider, custom_acme_url, challenge_type, status, domains_json, metadata_json,
    NULL, NULL, NULL, provider_kind, 0, renewal_enabled, sunset_at, renewal_lead_seconds, renewal_started_at,
    renewal_failures, renewal_next_attempt_at, created_at, updated_at, 1
FROM cert_requests;
-- Names are unique for each consumer, and among certificates without one. Older versions did not ensure
-- that: a certificate whose name was already taken has its own ID in name_conflict until it is renamed.
CREATE UNIQUE INDEX idx_certificates_name ON certificates (tenant_id, COALESCE(consumer_id, ''), name, name_conflict);

-- fingerprint is the lower-case hex SHA-256 of the leaf's DER bytes and serial its lower-case hex serial
-- number; both are empty if the leaf cannot be parsed. renew_after is when the CA suggests renewing.
CREATE TABLE certificate_versions (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    leaf_pem TEXT NOT NULL,
    chain_pem TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    provider_kind TEXT NOT NULL,
    acme_provider TEXT,
    custom_acme_url TEXT,
    challenge_type TEXT,
    fingerprint TEXT NOT NULL,
    serial TEXT NOT NULL,
    renew_after BIGINT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, certificate_id, sequence),
    FOREIGN KEY (tenant_id, certificate_id) REFERENCES certificates (tenant_id, id) ON DELETE CASCADE
);
INSERT INTO certificate_versions SELECT
    'default', id, request_id,
    ROW_NUMBER() OVER (PARTITION BY request_id ORDER BY created_at, id DESC), not_before, not_after, leaf_pem, chain_pem, private_key_pem,
    provider_kind, acme_provider, custom_acme_url, challenge_type, '', '', NULL, created_at
FROM cert_request_issuances WHERE request_id IN (SELECT id FROM cert_requests);

CREATE TABLE certificate_destinations (
    tenant_id TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (tenant_id, certificate_id, destination_id),
    UNIQUE (tenant_id, destination_id, path),
    FOREIGN KEY (tenant_id, certificate_id) REFERENCES certificates (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, destination_id) REFERENCES destinations (tenant_id, id)
);

CREATE TABLE deliveries (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    version_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed', 'drifted', 'superseded')),
    revision TEXT NOT NULL,
    last_error TEXT NOT NULL,
    delivered_at BIGINT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, version_id, destination_id),
    FOREIGN KEY (tenant_id, version_id) REFERENCES certificate_versions (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, destination_id) REFERENCES destinations (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE manual_csrs RENAME TO old_manual_csrs;
CREATE TABLE manual_csrs (
    tenant_id TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    csr_pem TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, certificate_id),
    FOREIGN KEY (tenant_id, certificate_id) REFERENCES certificates (tenant_id, id) ON DELETE CASCADE
);
INSERT INTO manual_csrs SELECT
    'default', request_id, csr_pem, private_key_pem, updated_at
FROM old_manual_csrs WHERE request_id IN (SELECT id FROM cert_requests);

ALTER TABLE manual_certs RENAME TO old_manual_certs;
CREATE TABLE manual_certs (
    tenant_id TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    cert_pem TEXT NOT NULL,
    chain_pem TEXT NOT NULL,
    key_pem TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, certificate_id),
    FOREIGN KEY (tenant_id, certificate_id) REFERENCES certificates (tenant_id, id) ON DELETE CASCADE
);
INSERT INTO manual_certs SELECT
    'default', request_id, cert_pem, chain_pem, key_pem, updated_at
FROM old_manual_certs WHERE request_id IN (SELECT id FROM cert_requests);

ALTER TABLE acme_accounts RENAME TO old_acme_accounts;
CREATE TABLE acme_accounts (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    directory_url TEXT NOT NULL,
    eab_kid TEXT NOT NULL,
    account_key_pem_enc TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, directory_url, eab_kid)
);
INSERT INTO acme_accounts SELECT
    'default', id, directory_url, eab_kid, account_key_pem_enc, created_at, updated_at
FROM old_acme_accounts;

ALTER TABLE audit_events RENAME TO old_audit_events;
CREATE TABLE audit_events (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details_json TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
INSERT INTO audit_events SELECT
    'default', id, actor, action, resource_type, resource_id, details_json, created_at
FROM old_audit_events;
CREATE INDEX idx_audit_events_created ON audit_events (tenant_id, created_at DESC);

ALTER TABLE data_keys RENAME TO old_data_keys;
CREATE TABLE data_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT NOT NULL,
    version INTEGER NOT NULL,
    wrapped_key TEXT NOT NULL,
    master_key_id TEXT NOT NULL,
    plaintext_removed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, version)
);
INSERT INTO data_keys SELECT
    tenant_id, id, version, wrapped_key, master_key_id, plaintext_removed, created_at
FROM old_data_keys;

ALTER TABLE jobs RENAME TO old_jobs;
-- Times are Unix milliseconds, so that they compare correctly. subject_id has no foreign key because
-- its table depends on the kind of job.
CREATE TABLE jobs (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    id TEXT PRIMARY KEY,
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
INSERT INTO jobs SELECT
    tenant_id, id, kind, subject_id, state, attempts, max_attempts, run_at, locked_by, locked_until,
    last_error, requested_by, trace_parent, baseline, created_at, updated_at, finished_at
FROM old_jobs;
-- At most one unfinished job per subject.
CREATE UNIQUE INDEX idx_jobs_active ON jobs (tenant_id, subject_id) WHERE state IN ('queued', 'running');
CREATE INDEX idx_jobs_state_run_at ON jobs (state, run_at);
CREATE INDEX idx_jobs_subject ON jobs (tenant_id, subject_id, created_at DESC);

ALTER TABLE http01_tokens RENAME TO old_http01_tokens;
-- ACME HTTP-01 answers, shared so that any replica can give them. The CA asks without saying for
-- whom, so tokens are unique across tenants.
CREATE TABLE http01_tokens (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    token TEXT PRIMARY KEY,
    key_auth TEXT NOT NULL,
    created_at BIGINT NOT NULL
);
INSERT INTO http01_tokens SELECT
    'default', token, key_auth, created_at
FROM old_http01_tokens;

-- Older versions did not enforce foreign keys on SQLite, so rows without a certificate can exist. They
-- hold private keys, so they are kept here for someone to look at.
CREATE TABLE orphaned_versions AS SELECT 'default' AS tenant_id, i.*
FROM cert_request_issuances i WHERE NOT EXISTS (SELECT 1 FROM cert_requests r WHERE r.id = i.request_id);
CREATE TABLE orphaned_manual_csrs AS SELECT 'default' AS tenant_id, o.*
FROM old_manual_csrs o WHERE NOT EXISTS (SELECT 1 FROM cert_requests r WHERE r.id = o.request_id);
CREATE TABLE orphaned_manual_certs AS SELECT 'default' AS tenant_id, o.*
FROM old_manual_certs o WHERE NOT EXISTS (SELECT 1 FROM cert_requests r WHERE r.id = o.request_id);

DROP TABLE cert_request_issuances;
DROP TABLE api_keys;
DROP TABLE cert_requests;
DROP TABLE old_manual_csrs;
DROP TABLE old_manual_certs;
DROP TABLE old_acme_accounts;
DROP TABLE old_audit_events;
DROP TABLE old_data_keys;
DROP TABLE old_jobs;
DROP TABLE old_http01_tokens;

-- +goose Down
-- Refuses to run, because the older schema cannot hold more than one tenant. Restore a backup instead.
CREATE TABLE migration_007_cannot_be_undone (n INTEGER NOT NULL CHECK (n = 0));
INSERT INTO migration_007_cannot_be_undone VALUES (1);
