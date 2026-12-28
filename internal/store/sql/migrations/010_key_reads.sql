-- +goose Up
-- When the private key of a version was last given out; NULL if it never was.
ALTER TABLE certificate_versions ADD COLUMN key_read_at BIGINT;

-- +goose Down
ALTER TABLE certificate_versions DROP COLUMN key_read_at;
