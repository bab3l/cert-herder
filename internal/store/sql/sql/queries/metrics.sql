-- These cover every tenant.

-- name: CountByExpiry :many
-- Counts the current versions, except of revoked certificates. The parameters after now are later times, in order.
SELECT CAST(CASE WHEN v.not_after <= sqlc.arg(now) THEN 'expired'
                 WHEN v.not_after <= sqlc.arg(in_1d) THEN '0-1d'
                 WHEN v.not_after <= sqlc.arg(in_7d) THEN '1-7d'
                 WHEN v.not_after <= sqlc.arg(in_14d) THEN '7-14d'
                 WHEN v.not_after <= sqlc.arg(in_30d) THEN '14-30d'
                 WHEN v.not_after <= sqlc.arg(in_90d) THEN '30-90d'
                 ELSE '90d+' END AS TEXT) AS expires_in,
       CAST(CASE WHEN c.provider_kind IN ('acme', 'internal') AND c.renewal_enabled = 1 AND NOT (v.provider_kind = 'internal' AND v.private_key_pem = '') AND (COALESCE(c.sunset_at, '') = '' OR c.sunset_at > sqlc.arg(now))
                 THEN 1 ELSE 0 END AS BIGINT) AS automatic,
       CAST(MIN(v.not_after) AS TEXT) AS first_not_after,
       COUNT(*) AS total
FROM certificates c
INNER JOIN certificate_versions v ON v.tenant_id = c.tenant_id AND v.certificate_id = c.id
    AND v.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = c.tenant_id AND m.certificate_id = c.id)
WHERE c.status <> 'revoked'
GROUP BY 1, 2;

-- name: CountDueJobs :many
-- Counts the jobs that no worker has taken although they may run, including those whose worker died.
SELECT kind, COUNT(*) AS total,
       CAST(MIN(CASE WHEN state = 'queued' THEN run_at ELSE locked_until END) AS BIGINT) AS due_since
FROM jobs
WHERE (state = 'queued' AND run_at <= sqlc.arg(now)) OR (state = 'running' AND locked_until <= sqlc.arg(now))
GROUP BY kind;
