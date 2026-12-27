-- name: InsertJob :execrows
INSERT INTO jobs (id, tenant_id, kind, subject_id, target_id, state, max_attempts, run_at, requested_by, trace_parent, baseline, created_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(tenant_id), sqlc.arg(kind), sqlc.arg(subject_id), sqlc.arg(target_id), 'queued', sqlc.arg(max_attempts),
        sqlc.arg(run_at), sqlc.arg(requested_by), sqlc.arg(trace_parent), sqlc.arg(baseline), sqlc.arg(created_at), sqlc.arg(updated_at))
ON CONFLICT DO NOTHING;

-- name: ReplaceQueuedJob :execrows
UPDATE jobs SET kind = sqlc.arg(kind), run_at = sqlc.arg(run_at), attempts = 0, max_attempts = sqlc.arg(max_attempts),
    requested_by = sqlc.arg(requested_by), trace_parent = sqlc.arg(trace_parent), baseline = sqlc.arg(baseline), updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(subject_id) AND target_id = sqlc.arg(target_id) AND state = 'queued';

-- name: GetActiveJob :one
SELECT * FROM jobs
WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(subject_id) AND target_id = sqlc.arg(target_id) AND state IN ('queued', 'running');

-- name: CountActiveJobs :one
SELECT COUNT(*) FROM jobs
WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(subject_id) AND state IN ('queued', 'running');

-- name: GetJob :one
SELECT * FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: ListJobsForSubject :many
SELECT * FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(subject_id)
ORDER BY created_at DESC, id LIMIT 50;

-- name: DeleteQueuedJobs :exec
DELETE FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(subject_id) AND state = 'queued';

-- The queries below serve the worker, which acts for every tenant.

-- name: GetClaimedJob :one
SELECT * FROM jobs WHERE id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by);

-- name: NextRunnableJobID :one
SELECT id FROM jobs
WHERE (state = 'queued' AND run_at <= sqlc.arg(run_at)) OR (state = 'running' AND locked_until <= sqlc.arg(locked_until))
ORDER BY run_at LIMIT 1;

-- name: ClaimJob :execrows
UPDATE jobs SET state = 'running', attempts = attempts + 1, locked_by = sqlc.arg(locked_by),
    locked_until = sqlc.arg(locked_until), updated_at = sqlc.arg(now)
WHERE id = sqlc.arg(id)
  AND ((state = 'queued' AND run_at <= sqlc.arg(now)) OR (state = 'running' AND locked_until <= sqlc.arg(now)));

-- name: ExtendJob :execrows
UPDATE jobs SET locked_until = sqlc.arg(locked_until)
WHERE id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by) AND state = 'running';

-- name: ReleaseJob :execrows
UPDATE jobs SET state = sqlc.arg(state), attempts = sqlc.arg(attempts), run_at = sqlc.arg(run_at),
    last_error = sqlc.arg(last_error), locked_by = '', locked_until = 0,
    finished_at = sqlc.arg(finished_at), updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by) AND state = 'running';

-- name: DeleteFinishedJobs :execrows
DELETE FROM jobs WHERE finished_at > 0 AND finished_at < sqlc.arg(finished_at);

-- name: CountJobs :many
SELECT kind, state, COUNT(*) AS total FROM jobs GROUP BY kind, state ORDER BY kind, state;
