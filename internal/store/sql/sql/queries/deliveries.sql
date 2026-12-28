-- name: UpsertDelivery :exec
INSERT INTO deliveries (tenant_id, id, version_id, destination_id, state, revision, last_error, delivered_at, path, destination_revision, checked_at, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(version_id), sqlc.arg(destination_id), sqlc.arg(state), sqlc.arg(revision), sqlc.arg(last_error), sqlc.arg(delivered_at), sqlc.arg(path), sqlc.arg(destination_revision), sqlc.arg(checked_at), sqlc.arg(created_at), sqlc.arg(updated_at))
ON CONFLICT (tenant_id, version_id, destination_id) DO UPDATE SET
    state = excluded.state,
    revision = excluded.revision,
    last_error = excluded.last_error,
    delivered_at = excluded.delivered_at,
    path = excluded.path,
    destination_revision = excluded.destination_revision,
    checked_at = excluded.checked_at,
    updated_at = excluded.updated_at;

-- name: GetDelivery :one
SELECT * FROM deliveries
WHERE tenant_id = sqlc.arg(tenant_id) AND version_id = sqlc.arg(version_id) AND destination_id = sqlc.arg(destination_id);

-- name: ListDeliveries :many
SELECT d.* FROM deliveries d
INNER JOIN certificate_versions v ON v.tenant_id = d.tenant_id AND v.id = d.version_id
WHERE d.tenant_id = sqlc.arg(tenant_id) AND v.certificate_id = sqlc.arg(certificate_id)
ORDER BY d.created_at DESC, d.id;

-- name: SupersedeDeliveries :exec
-- Marks what a newer version at the same destination replaces. One that is in place stays delivered until a
-- newer one is delivered too.
UPDATE deliveries SET state = 'superseded', updated_at = sqlc.arg(updated_at)
WHERE deliveries.tenant_id = sqlc.arg(tenant_id) AND deliveries.destination_id = sqlc.arg(destination_id) AND deliveries.state <> 'superseded'
  AND deliveries.version_id IN (SELECT v.id FROM certificate_versions v WHERE v.tenant_id = sqlc.arg(tenant_id) AND v.certificate_id = sqlc.arg(certificate_id))
  AND EXISTS (
    SELECT 1 FROM deliveries newer
    INNER JOIN certificate_versions nv ON nv.tenant_id = newer.tenant_id AND nv.id = newer.version_id
    INNER JOIN certificate_versions ov ON ov.tenant_id = nv.tenant_id AND ov.certificate_id = nv.certificate_id AND ov.sequence < nv.sequence
    WHERE ov.tenant_id = deliveries.tenant_id AND ov.id = deliveries.version_id AND newer.destination_id = deliveries.destination_id
      AND (newer.state = 'delivered' OR deliveries.state <> 'delivered'));

-- name: GetVersionCertificate :one
SELECT certificate_id FROM certificate_versions WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: ListDeliveryTargets :many
SELECT cd.destination_id, cd.path, dst.revision AS destination_revision,
       COALESCE(j.run_at, 0) AS job_run_at, COALESCE(j.last_error, '') AS job_error,
       COALESCE(l.run_at, 0) AS login_run_at, COALESCE(l.last_error, '') AS login_error
FROM certificate_destinations cd
INNER JOIN destinations dst ON dst.tenant_id = cd.tenant_id AND dst.id = cd.destination_id
LEFT JOIN jobs j ON j.tenant_id = cd.tenant_id AND j.subject_id = cd.certificate_id AND j.target_id = cd.destination_id AND j.state IN ('queued', 'running')
LEFT JOIN jobs l ON l.tenant_id = cd.tenant_id AND l.subject_id = cd.destination_id AND l.target_id = '' AND l.state IN ('queued', 'running')
    AND l.baseline = CAST(dst.revision AS TEXT)
WHERE cd.tenant_id = sqlc.arg(tenant_id) AND cd.certificate_id = sqlc.arg(certificate_id)
ORDER BY cd.destination_id;

-- name: GetDestinationPath :one
SELECT path FROM certificate_destinations
WHERE tenant_id = sqlc.arg(tenant_id) AND destination_id = sqlc.arg(destination_id) ORDER BY path LIMIT 1;

-- name: DeliverySummaries :many
SELECT cd.certificate_id,
       CAST(CASE WHEN d.path = cd.path AND d.destination_revision = dst.revision AND d.state <> 'superseded' THEN d.state ELSE 'pending' END AS TEXT) AS state
FROM certificate_destinations cd
INNER JOIN destinations dst ON dst.tenant_id = cd.tenant_id AND dst.id = cd.destination_id
LEFT JOIN certificate_versions v ON v.tenant_id = cd.tenant_id AND v.certificate_id = cd.certificate_id
    AND v.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = cd.tenant_id AND m.certificate_id = cd.certificate_id)
LEFT JOIN deliveries d ON d.tenant_id = v.tenant_id AND d.version_id = v.id AND d.destination_id = cd.destination_id
WHERE cd.tenant_id = sqlc.arg(tenant_id) AND (CAST(sqlc.arg(certificate_id) AS TEXT) = '' OR cd.certificate_id = sqlc.arg(certificate_id));

-- name: WakeDestinationJobs :exec
-- Runs what waits to try the destination again, now that its settings have changed.
UPDATE jobs SET run_at = sqlc.arg(run_at), attempts = 0, updated_at = sqlc.arg(run_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND target_id = sqlc.arg(destination_id) AND state = 'queued' AND run_at > sqlc.arg(run_at);

-- Login attempts are kept as jobs that have already ended. The subject is the role, the target one of the
-- destinations that use it, and the baseline the credential.

-- name: InsertLoginAttempt :exec
INSERT INTO jobs (id, tenant_id, kind, subject_id, target_id, state, attempts, max_attempts, run_at, requested_by, trace_parent, baseline, finished_at, created_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(tenant_id), 'delivery.login_attempt', sqlc.arg(role_id), sqlc.arg(destination_id), 'failed', 1, 1,
        sqlc.arg(at), sqlc.arg(requested_by), '', sqlc.arg(credential), sqlc.arg(at), sqlc.arg(at), sqlc.arg(at));

-- name: ListLoginAttempts :many
SELECT * FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND kind = 'delivery.login_attempt'
ORDER BY finished_at DESC, id;

-- name: SetLoginRefusal :exec
UPDATE jobs SET last_error = sqlc.arg(last_error), updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND kind = 'delivery.login_attempt';

-- name: ForgiveLogins :exec
-- For after a login that worked. Refusals recorded since it began may have come after it at the server, which
-- then still counts them. An attempt without a refusal may still be in progress, unless it is old.
UPDATE jobs SET state = 'succeeded'
WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(role_id) AND kind = 'delivery.login_attempt'
  AND ((last_error <> '' AND updated_at <= sqlc.arg(refused_before)) OR (last_error = '' AND finished_at <= sqlc.arg(unanswered_before)));

-- name: WakeLoginJob :exec
-- Runs the job that waits to try a destination's login again, unless the destination has changed since.
UPDATE jobs SET run_at = sqlc.arg(run_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND subject_id = sqlc.arg(destination_id) AND kind = 'delivery.login' AND baseline = sqlc.arg(revision)
  AND state = 'queued' AND run_at > sqlc.arg(run_at);

-- name: ListLoginJobs :many
SELECT * FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND kind = 'delivery.login' AND state IN ('queued', 'running');

-- name: DetachLoginAttempt :exec
-- The attempt still counts for the role, but says nothing about its credential any more.
UPDATE jobs SET baseline = '' WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND kind = 'delivery.login_attempt';

-- name: DeleteLoginAttempt :exec
DELETE FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND kind = 'delivery.login_attempt';

-- name: DeleteOldLoginAttempts :exec
DELETE FROM jobs WHERE tenant_id = sqlc.arg(tenant_id) AND kind = 'delivery.login_attempt' AND finished_at < sqlc.arg(finished_before);

-- The queries below cover every tenant.

-- name: CountDeliveries :many
SELECT CAST(CASE WHEN d.path = cd.path AND d.destination_revision = dst.revision AND d.state <> 'superseded' THEN d.state ELSE 'pending' END AS TEXT) AS state,
       CAST(CASE WHEN d.path = cd.path AND d.destination_revision = dst.revision AND d.state = 'pending' AND d.last_error <> '' THEN 1 ELSE 0 END AS BIGINT) AS retrying,
       COUNT(*) AS total
FROM certificate_destinations cd
INNER JOIN destinations dst ON dst.tenant_id = cd.tenant_id AND dst.id = cd.destination_id
INNER JOIN certificate_versions v ON v.tenant_id = cd.tenant_id AND v.certificate_id = cd.certificate_id
    AND v.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = cd.tenant_id AND m.certificate_id = cd.certificate_id)
LEFT JOIN deliveries d ON d.tenant_id = v.tenant_id AND d.version_id = v.id AND d.destination_id = cd.destination_id
GROUP BY 1, 2 ORDER BY 1, 2;

-- name: ListDueDeliveries :many
-- A job that failed for good was rejected, which the delivery's state says too, or broke down. Then it is not
-- repeated at once, unless the settings have changed. After a refused login the job of kind delivery.login
-- decides instead.
SELECT cd.tenant_id, cd.certificate_id, cd.destination_id,
       CAST(CASE WHEN d.path = cd.path AND d.destination_revision = dst.revision AND d.state IN ('delivered', 'failed') THEN 1 ELSE 0 END AS BIGINT) AS only_check
FROM certificate_destinations cd
INNER JOIN destinations dst ON dst.tenant_id = cd.tenant_id AND dst.id = cd.destination_id
INNER JOIN certificate_versions v ON v.tenant_id = cd.tenant_id AND v.certificate_id = cd.certificate_id
    AND v.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = cd.tenant_id AND m.certificate_id = cd.certificate_id)
LEFT JOIN deliveries d ON d.tenant_id = v.tenant_id AND d.version_id = v.id AND d.destination_id = cd.destination_id
WHERE (d.id IS NULL OR d.path <> cd.path OR d.destination_revision <> dst.revision OR d.state IN ('pending', 'superseded')
       OR ((d.state = 'delivered' OR (d.state = 'failed' AND d.delivered_at IS NOT NULL)) AND COALESCE(d.checked_at, 0) < sqlc.arg(checked_before))
       OR (d.state = 'drifted' AND COALESCE(d.delivered_at, 0) < sqlc.arg(repair_before)))
  AND NOT EXISTS (
    SELECT 1 FROM jobs j WHERE j.tenant_id = cd.tenant_id AND j.subject_id = cd.certificate_id AND j.target_id = cd.destination_id
      AND j.state IN ('queued', 'running'))
  AND (d.path <> cd.path OR d.destination_revision <> dst.revision OR sqlc.arg(failed_before) > COALESCE((
    SELECT MAX(f.finished_at) FROM jobs f WHERE f.tenant_id = cd.tenant_id AND f.subject_id = cd.certificate_id AND f.target_id = cd.destination_id
      AND f.state = 'failed' AND f.last_error NOT LIKE '%vault login failed%'), 0))
  AND NOT EXISTS (
    SELECT 1 FROM jobs l WHERE l.tenant_id = cd.tenant_id AND l.subject_id = cd.destination_id AND l.target_id = ''
      AND l.state IN ('queued', 'running') AND l.baseline = CAST(dst.revision AS TEXT))
LIMIT sqlc.arg(row_limit);

-- name: DeleteDeliveryChecks :exec
DELETE FROM jobs WHERE kind = 'delivery.check' AND state = 'succeeded' AND finished_at < sqlc.arg(finished_before);
