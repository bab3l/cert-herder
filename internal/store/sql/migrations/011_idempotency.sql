-- +goose Up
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

-- +goose Down
DROP TABLE idempotent_requests;
