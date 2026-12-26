-- +goose Up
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

-- +goose Down
-- Refuses to run while keys exist, because encrypted values would become unreadable.
CREATE TABLE data_keys_must_be_empty (n INTEGER NOT NULL CHECK (n = 0));
INSERT INTO data_keys_must_be_empty SELECT COUNT(*) FROM data_keys;
DROP TABLE data_keys_must_be_empty;
DROP TABLE data_keys;
