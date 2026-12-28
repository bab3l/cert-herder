-- +goose Up
-- When the private key of a version was last given out; NULL if it never was.
ALTER TABLE certificate_versions ADD COLUMN key_read_at BIGINT;
-- When a version was last delivered. Kept here because deleting a destination deletes its deliveries.
ALTER TABLE certificate_versions ADD COLUMN delivered_at BIGINT;
UPDATE certificate_versions SET delivered_at =
    (SELECT MAX(d.delivered_at) FROM deliveries d WHERE d.tenant_id = certificate_versions.tenant_id AND d.version_id = certificate_versions.id);

-- +goose Down
ALTER TABLE certificate_versions DROP COLUMN delivered_at;
ALTER TABLE certificate_versions DROP COLUMN key_read_at;
