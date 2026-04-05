-- name: ListCertRequests :many
SELECT id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
       status, domains_json, metadata_json, created_at, updated_at,
       renewal_enabled, sunset_at, renewal_lead_seconds, renewal_started_at
FROM cert_requests
ORDER BY created_at DESC;

-- name: GetCertRequest :one
SELECT id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
       status, domains_json, metadata_json, created_at, updated_at,
       renewal_enabled, sunset_at, renewal_lead_seconds, renewal_started_at
FROM cert_requests
WHERE id = sqlc.arg(id);

-- name: CreateCertRequest :exec
INSERT INTO cert_requests (
    id, name, provider_kind, acme_provider, custom_acme_url, challenge_type,
    status, domains_json, metadata_json, created_at, updated_at,
    renewal_enabled, sunset_at, renewal_lead_seconds, renewal_started_at
) VALUES (
    sqlc.arg(id), sqlc.arg(name), sqlc.arg(provider_kind), sqlc.arg(acme_provider), sqlc.arg(custom_acme_url), sqlc.arg(challenge_type),
    sqlc.arg(status), sqlc.arg(domains_json), sqlc.arg(metadata_json), sqlc.arg(created_at), sqlc.arg(updated_at),
    sqlc.arg(renewal_enabled), sqlc.arg(sunset_at), sqlc.arg(renewal_lead_seconds), sqlc.arg(renewal_started_at)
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
    renewal_lead_seconds = sqlc.arg(renewal_lead_seconds),
    renewal_started_at = sqlc.arg(renewal_started_at)
WHERE id = sqlc.arg(id);

-- name: SetCertRequestRenewalStarted :execrows
UPDATE cert_requests SET
    renewal_started_at = sqlc.arg(renewal_started_at),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id);
