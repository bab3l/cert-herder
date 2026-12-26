-- name: ListCertRequests :many
SELECT id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
       status, domains_json, metadata_json, created_at, updated_at,
       renewal_enabled, sunset_at, renewal_lead_seconds, renewal_started_at,
       renewal_failures, renewal_next_attempt_at
FROM cert_requests
ORDER BY created_at DESC;

-- name: GetCertRequest :one
SELECT id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
       status, domains_json, metadata_json, created_at, updated_at,
       renewal_enabled, sunset_at, renewal_lead_seconds, renewal_started_at,
       renewal_failures, renewal_next_attempt_at
FROM cert_requests
WHERE id = sqlc.arg(id);

-- name: CreateCertRequest :exec
INSERT INTO cert_requests (
    id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
    status, domains_json, metadata_json, created_at, updated_at,
    renewal_enabled, sunset_at, renewal_lead_seconds
) VALUES (
    sqlc.arg(id), sqlc.arg(name), sqlc.arg(provider_kind), sqlc.arg(acme_provider), sqlc.arg(custom_acme_url), sqlc.arg(challenge_type),
    sqlc.arg(status), sqlc.arg(domains_json), sqlc.arg(metadata_json), sqlc.arg(created_at), sqlc.arg(updated_at),
    sqlc.arg(renewal_enabled), sqlc.arg(sunset_at), sqlc.arg(renewal_lead_seconds)
);

-- name: UpdateCertRequest :execrows
UPDATE cert_requests SET
    name = sqlc.arg(name),
    provider_kind = sqlc.arg(provider_kind),
    acme_provider = sqlc.arg(acme_provider),
    custom_acme_url = sqlc.arg(custom_acme_url),
    challenge_type = sqlc.arg(challenge_type),
    status = sqlc.arg(status),
    domains_json = sqlc.arg(domains_json),
    metadata_json = sqlc.arg(metadata_json),
    updated_at = sqlc.arg(updated_at),
    renewal_enabled = sqlc.arg(renewal_enabled),
    sunset_at = sqlc.arg(sunset_at),
    renewal_lead_seconds = sqlc.arg(renewal_lead_seconds)
WHERE id = sqlc.arg(id);

-- name: SetCertRequestStatus :execrows
UPDATE cert_requests SET status = sqlc.arg(status), updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id);

-- name: ClaimCertRequestRenewal :execrows
-- Takes the per-request lock unless another worker holds one newer than stale_before.
UPDATE cert_requests SET
    renewal_started_at = sqlc.arg(started_at),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
  AND (renewal_started_at IS NULL OR renewal_started_at < sqlc.arg(stale_before));

-- name: FinishCertRequestRenewal :execrows
-- Releases the lock only if it is still the one this worker took.
UPDATE cert_requests SET
    renewal_started_at = NULL,
    renewal_failures = sqlc.arg(failures),
    renewal_next_attempt_at = sqlc.arg(next_attempt_at),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
  AND renewal_started_at = sqlc.arg(started_at);
