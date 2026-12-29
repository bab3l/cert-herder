-- name: InsertJob :execrows
INSERT INTO jobs (id, tenant_id, kind, subject_id, target_id, state, max_attempts, run_at, requested_by, trace_parent, baseline, created_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(tenant_id), sqlc.arg(kind), sqlc.arg(subject_id), sqlc.arg(target_id), 'queued', sqlc.arg(max_attempts),
        sqlc.arg(run_at), sqlc.arg(requested_by), sqlc.arg(trace_parent), sqlc.arg(baseline), sqlc.arg(created_at), sqlc.arg(updated_at))
ON CONFLICT DO NOTHING;

-- name: ReplaceQueuedJob :execrows
-- An error that concerns another baseline, such as a destination's old settings, does not apply any more.
UPDATE jobs SET kind = sqlc.arg(kind), run_at = sqlc.arg(run_at), attempts = 0, max_attempts = sqlc.arg(max_attempts),
    requested_by = sqlc.arg(requested_by), trace_parent = sqlc.arg(trace_parent), baseline = sqlc.arg(baseline), updated_at = sqlc.arg(updated_at),
    last_error = CASE WHEN baseline = sqlc.arg(baseline) THEN last_error ELSE '' END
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
ORDER BY created_at DESC, id LIMIT sqlc.arg(max_rows);

-- name: DeleteQueuedJobs :exec
DELETE FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(subject_id) AND state = 'queued';

-- name: DeleteQueuedCertificateJobs :exec
-- Leaves deliveries, which have a target.
DELETE FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(subject_id) AND target_id = '' AND state = 'queued';

-- name: DeleteQueuedRevocationJobs :exec
DELETE FROM jobs WHERE jobs.tenant_id = sqlc.arg(tenant_id) AND kind = 'cert.revoke' AND state = 'queued'
  AND subject_id IN (SELECT v.id FROM certificate_versions v WHERE v.tenant_id = sqlc.arg(tenant_id) AND v.fingerprint = sqlc.arg(fingerprint));

-- The queries below serve the worker, which acts for every tenant.

-- name: GetClaimedJob :one
SELECT * FROM jobs WHERE id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by);

-- name: NextRunnableJobs :many
-- The next job of each tenant that has one, those with the fewest running jobs first. sort is
-- 'delivery' or 'other'. held has "id:revision," for each destination that must wait.
SELECT q.id, q.tenant_id FROM (
    SELECT j.id, j.tenant_id, j.run_at,
           ROW_NUMBER() OVER (PARTITION BY j.tenant_id ORDER BY j.run_at, j.id) AS place
    FROM jobs j
    WHERE ((j.state = 'queued' AND j.run_at <= sqlc.arg(now)) OR (j.state = 'running' AND j.locked_until <= sqlc.arg(now)))
      AND CASE WHEN j.kind LIKE 'delivery.%' THEN 'delivery' ELSE 'other' END = sqlc.arg(sort)
      AND CASE WHEN j.target_id = '' THEN j.subject_id ELSE j.target_id END NOT IN (
        SELECT d.id FROM destinations d WHERE CAST(sqlc.arg(held) AS TEXT) LIKE '%' || d.id || ':' || CAST(d.revision AS TEXT) || ',%')
      AND j.target_id NOT IN (
        SELECT l.subject_id FROM jobs l
        INNER JOIN destinations ld ON ld.tenant_id = l.tenant_id AND ld.id = l.subject_id AND l.baseline = CAST(ld.revision AS TEXT)
        WHERE l.kind = 'delivery.login' AND l.state IN ('queued', 'running'))
) q
LEFT JOIN (
    SELECT r.tenant_id, COUNT(*) AS total FROM jobs r
    WHERE r.state = 'running' AND r.locked_until > sqlc.arg(now)
      AND CASE WHEN r.kind LIKE 'delivery.%' THEN 'delivery' ELSE 'other' END = sqlc.arg(sort)
    GROUP BY r.tenant_id
) busy ON busy.tenant_id = q.tenant_id
WHERE q.place = 1
ORDER BY COALESCE(busy.total, 0), q.run_at, q.tenant_id;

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
