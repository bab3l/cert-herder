-- +goose Up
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

-- +goose Down
DROP INDEX IF EXISTS idx_api_keys_key_id;
DROP TABLE IF EXISTS api_keys;
