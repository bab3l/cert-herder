-- +goose Up
ALTER TABLE cert_requests ADD COLUMN renewal_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cert_requests ADD COLUMN renewal_next_attempt_at TEXT;

-- +goose Down
ALTER TABLE cert_requests DROP COLUMN renewal_next_attempt_at;
ALTER TABLE cert_requests DROP COLUMN renewal_failures;
