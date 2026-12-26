-- +goose Up
-- Times are Unix milliseconds, so that they compare correctly.
CREATE TABLE jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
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

-- At most one unfinished job per subject.
CREATE UNIQUE INDEX idx_jobs_active ON jobs (tenant_id, subject_id) WHERE state IN ('queued', 'running');
CREATE INDEX idx_jobs_state_run_at ON jobs (state, run_at);
CREATE INDEX idx_jobs_subject ON jobs (tenant_id, subject_id, created_at DESC);

-- ACME HTTP-01 answers, shared so that any replica can give them.
CREATE TABLE http01_tokens (
    token TEXT PRIMARY KEY,
    key_auth TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

-- +goose Down
DROP TABLE http01_tokens;
DROP TABLE jobs;
