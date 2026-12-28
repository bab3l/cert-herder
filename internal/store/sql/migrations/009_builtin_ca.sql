-- +goose Up
-- CA certificates of issuers with the type builtin. A root is one whose key was made here to sign the others.
-- private_key is encrypted, and empty for a root whose key was deleted. chain_pem goes from the certificate's
-- issuer up to and including the root. crl_id is the name in the public address of the CRL, and crl_due_at
-- when to sign the next one. Two rows must not publish CRLs for the same key, not even in two tenants. subject is
-- in lower case; relying parties find CAs and CRLs by it. An imported CA may have signed what is not recorded here.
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

-- Keys that others may have, from revocations. They stay when the certificates and CAs are deleted.
CREATE TABLE compromised_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants (id),
    public_key_hash TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, public_key_hash)
);

-- Filled by the program for the versions that are there already. It is empty if the certificate cannot be read.
ALTER TABLE certificate_versions ADD COLUMN public_key_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_certificate_versions_key ON certificate_versions (tenant_id, public_key_hash);
CREATE INDEX idx_certificate_versions_fingerprint ON certificate_versions (tenant_id, fingerprint);

-- For versions from any internal CA, set when cert-herder revoked them.
ALTER TABLE certificate_versions ADD COLUMN revoked_at BIGINT;
ALTER TABLE certificate_versions ADD COLUMN revocation_reason TEXT NOT NULL DEFAULT '';
-- Set when a revocation is decided, until the CA has confirmed it. revocation_reason is then the one to tell the CA.
ALTER TABLE certificate_versions ADD COLUMN revocation_pending INTEGER NOT NULL DEFAULT 0;
-- The issuer that signed the version, as the certificate can get another one. It has no foreign key, because the
-- issuer may be deleted. Versions that are there already have none; no internal CA signed them.
ALTER TABLE certificate_versions ADD COLUMN issuer_id TEXT;

-- +goose Down
-- Refuses to run while there are CAs, because their keys would be lost.
CREATE TABLE migration_009_would_delete_cas (n INTEGER NOT NULL CHECK (n = 0));
INSERT INTO migration_009_would_delete_cas SELECT COUNT(*) FROM ca_authorities;
DROP TABLE migration_009_would_delete_cas;
ALTER TABLE certificate_versions DROP COLUMN issuer_id;
ALTER TABLE certificate_versions DROP COLUMN revocation_pending;
ALTER TABLE certificate_versions DROP COLUMN revocation_reason;
ALTER TABLE certificate_versions DROP COLUMN revoked_at;
DROP INDEX idx_certificate_versions_fingerprint;
DROP INDEX idx_certificate_versions_key;
ALTER TABLE certificate_versions DROP COLUMN public_key_hash;
DROP TABLE compromised_keys;
DROP TABLE ca_issued;
DROP TABLE ca_authorities;
