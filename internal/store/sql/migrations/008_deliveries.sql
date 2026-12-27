-- +goose Up
-- target_id is the destination of a delivery job, and empty for work on the certificate itself, so that
-- delivering and issuing do not wait for each other.
ALTER TABLE jobs ADD COLUMN target_id TEXT NOT NULL DEFAULT '';
DROP INDEX idx_jobs_active;
-- At most one unfinished job per subject and target.
CREATE UNIQUE INDEX idx_jobs_active ON jobs (tenant_id, subject_id, target_id) WHERE state IN ('queued', 'running');

-- When to ask the CA again when it suggests renewing; NULL if it was never asked.
ALTER TABLE certificate_versions ADD COLUMN renew_check_at BIGINT;

-- path is where the version was last sent. destination_revision is the revision of the destination then.
-- checked_at is when the destination was last seen to hold the version, or found not to.
ALTER TABLE deliveries ADD COLUMN path TEXT NOT NULL DEFAULT '';
ALTER TABLE deliveries ADD COLUMN destination_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE deliveries ADD COLUMN checked_at BIGINT;

-- +goose Down
ALTER TABLE deliveries DROP COLUMN checked_at;
ALTER TABLE deliveries DROP COLUMN destination_revision;
ALTER TABLE deliveries DROP COLUMN path;
ALTER TABLE certificate_versions DROP COLUMN renew_check_at;
DROP INDEX idx_jobs_active;
DELETE FROM jobs WHERE target_id <> '';
ALTER TABLE jobs DROP COLUMN target_id;
CREATE UNIQUE INDEX idx_jobs_active ON jobs (tenant_id, subject_id) WHERE state IN ('queued', 'running');
