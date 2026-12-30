CREATE TABLE tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL
);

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
    renew_check_at BIGINT,
    key_read_at BIGINT,
    delivered_at BIGINT,
    public_key_hash TEXT NOT NULL DEFAULT '',
    revoked_at BIGINT,
    revocation_reason TEXT NOT NULL DEFAULT '',
    revocation_pending INTEGER NOT NULL DEFAULT 0,
    issuer_id TEXT,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, certificate_id, sequence),
    FOREIGN KEY (tenant_id, certificate_id) REFERENCES certificates (tenant_id, id) ON DELETE CASCADE
);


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
    path TEXT NOT NULL DEFAULT '',
    destination_revision BIGINT NOT NULL DEFAULT 0,
    checked_at BIGINT,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, version_id, destination_id),
    FOREIGN KEY (tenant_id, version_id) REFERENCES certificate_versions (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, destination_id) REFERENCES destinations (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE manual_csrs (
    tenant_id TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    csr_pem TEXT NOT NULL,
    private_key_pem TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, certificate_id),
    FOREIGN KEY (tenant_id, certificate_id) REFERENCES certificates (tenant_id, id) ON DELETE CASCADE
);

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

CREATE INDEX idx_audit_events_created ON audit_events (tenant_id, created_at DESC);
CREATE INDEX idx_audit_events_refused ON audit_events (tenant_id, created_at DESC)
WHERE action IN ('credential.auth_failure', 'auth.login_failure');
CREATE INDEX idx_audit_events_others ON audit_events (tenant_id, created_at DESC)
WHERE action NOT IN ('credential.auth_failure', 'auth.login_failure');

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
    finished_at BIGINT NOT NULL DEFAULT 0,
    target_id TEXT NOT NULL DEFAULT ''
);

-- At most one unfinished job per subject and target.
CREATE UNIQUE INDEX idx_jobs_active ON jobs (tenant_id, subject_id, target_id) WHERE state IN ('queued', 'running');
CREATE INDEX idx_jobs_state_run_at ON jobs (state, run_at);
CREATE INDEX idx_jobs_subject ON jobs (tenant_id, subject_id, created_at DESC);

-- ACME HTTP-01 answers, shared so that any replica can give them. The CA asks without saying for
-- whom, so tokens are unique across tenants.
CREATE TABLE http01_tokens (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    token TEXT PRIMARY KEY,
    key_auth TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

-- CA certificates of issuers with the type builtin. A root is one whose key was made here to sign the others.
-- private_key is encrypted, and empty for a root whose key was deleted. chain_pem goes from the certificate's
-- issuer up to and including the root. crl_id is the name in the public address of the CRL, and crl_due_at
-- when to sign the next one. public_key_hash keeps two rows from publishing CRLs for the same key.
CREATE TABLE ca_authorities (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    issuer_id TEXT NOT NULL,
    root INTEGER NOT NULL,
    root_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'ready', 'active', 'retired')),
    public_key_hash TEXT NOT NULL UNIQUE,
    subject TEXT NOT NULL,
    imported INTEGER NOT NULL DEFAULT 0,
    private_key TEXT NOT NULL,
    csr_pem TEXT NOT NULL,
    certificate_pem TEXT NOT NULL,
    chain_pem TEXT NOT NULL,
    not_before BIGINT NOT NULL,
    not_after BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    activated_at BIGINT,
    retired_at BIGINT,
    revoked_at BIGINT,
    revocation_reason TEXT NOT NULL DEFAULT '',
    key_exported_at BIGINT,
    crl_id TEXT NOT NULL UNIQUE,
    crl_number BIGINT NOT NULL DEFAULT 0,
    crl_der TEXT NOT NULL DEFAULT '',
    crl_next_update BIGINT,
    crl_due_at BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, subject),
    FOREIGN KEY (tenant_id, issuer_id) REFERENCES issuers (tenant_id, id),
    FOREIGN KEY (tenant_id, root_id) REFERENCES ca_authorities (tenant_id, id)
);
CREATE UNIQUE INDEX idx_ca_authorities_active ON ca_authorities (tenant_id, issuer_id) WHERE state = 'active';

-- Every certificate that a CA here has signed, including those whose certificate was deleted since. So
-- certificate_id has no foreign key; it is empty for the certificate of a CA.
CREATE TABLE ca_issued (
    tenant_id TEXT NOT NULL,
    authority_id TEXT NOT NULL,
    serial TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key_hash TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    names_json TEXT NOT NULL,
    not_before BIGINT NOT NULL,
    not_after BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    revoked_at BIGINT,
    revocation_reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, authority_id, serial),
    FOREIGN KEY (tenant_id, authority_id) REFERENCES ca_authorities (tenant_id, id)
);
CREATE INDEX idx_ca_issued_serial ON ca_issued (tenant_id, serial);
CREATE INDEX idx_ca_issued_key ON ca_issued (tenant_id, public_key_hash);

CREATE TABLE compromised_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    public_key_hash TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, public_key_hash)
);

-- Requests with an Idempotency-Key, for a day. request and answer are encrypted, because they can hold API keys. An
-- empty answer means that the request is being worked on until locked_until, or was interrupted.
CREATE TABLE idempotent_requests (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request TEXT NOT NULL,
    answer TEXT NOT NULL DEFAULT '',
    locked_by TEXT NOT NULL,
    locked_until BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, credential_id, idempotency_key),
    FOREIGN KEY (tenant_id, credential_id) REFERENCES credentials (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_idempotent_requests_expiry ON idempotent_requests (expires_at);
