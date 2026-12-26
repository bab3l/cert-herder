-- name: InsertCertIssuance :exec
INSERT INTO cert_request_issuances (
    id, request_id, not_before, not_after,
    leaf_pem, chain_pem, private_key_pem,
    provider_kind, acme_provider, custom_acme_url, challenge_type, created_at
) VALUES (
    sqlc.arg(id), sqlc.arg(request_id), sqlc.arg(not_before), sqlc.arg(not_after),
    sqlc.arg(leaf_pem), sqlc.arg(chain_pem), sqlc.arg(private_key_pem),
    sqlc.arg(provider_kind), sqlc.arg(acme_provider), sqlc.arg(custom_acme_url), sqlc.arg(challenge_type), sqlc.arg(created_at)
);

-- name: GetLatestIssuanceForRequest :one
SELECT id, request_id, not_before, not_after,
       leaf_pem, chain_pem, private_key_pem,
       provider_kind, acme_provider, custom_acme_url, challenge_type, created_at
FROM cert_request_issuances
WHERE request_id = sqlc.arg(request_id)
ORDER BY created_at DESC
LIMIT 1;

-- name: ListACMERenewalScanRows :many
-- 'renewing' is included so that work abandoned by a crash is retried once its lock is stale.
-- Eligibility (sunset, stale renewal, backoff, validity vs lead) is applied in Go for per-request renewal_lead_seconds.
SELECT cr.id, cr.sunset_at, cr.renewal_lead_seconds, cr.renewal_started_at,
       cr.renewal_next_attempt_at, li.not_before, li.not_after
FROM cert_requests cr
INNER JOIN (
    SELECT i.request_id, i.not_before, i.not_after
    FROM cert_request_issuances i
    INNER JOIN (
        SELECT request_id, MAX(created_at) AS max_created
        FROM cert_request_issuances
        GROUP BY request_id
    ) latest ON i.request_id = latest.request_id AND i.created_at = latest.max_created
) li ON li.request_id = cr.id
WHERE cr.provider_kind = 'acme'
  AND cr.renewal_enabled = 1
  AND cr.status IN ('issued', 'failed', 'renewing');
