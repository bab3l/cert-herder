-- name: ListCertificates :many
SELECT * FROM certificates WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY created_at DESC;

-- name: GetCertificate :one
SELECT * FROM certificates WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: InsertCertificate :exec
INSERT INTO certificates (tenant_id, id, name, provider_kind, acme_provider, custom_acme_url, challenge_type, domains_json, metadata_json, consumer_id, profile_id, issuer_id, key_exposed, renewal_enabled, sunset_at, renewal_lead_seconds, status, source, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(name), sqlc.arg(provider_kind), sqlc.arg(acme_provider), sqlc.arg(custom_acme_url), sqlc.arg(challenge_type), sqlc.arg(domains_json), sqlc.arg(metadata_json), sqlc.arg(consumer_id), sqlc.arg(profile_id), sqlc.arg(issuer_id), sqlc.arg(key_exposed), sqlc.arg(renewal_enabled), sqlc.arg(sunset_at), sqlc.arg(renewal_lead_seconds), sqlc.arg(status), sqlc.arg(source), sqlc.arg(created_at), sqlc.arg(updated_at));

-- name: UpdateCertificate :execrows
UPDATE certificates SET
    name_conflict = CASE
        WHEN name = sqlc.arg(name) AND COALESCE(consumer_id, '') = COALESCE(sqlc.arg(consumer_id), '') THEN name_conflict
        ELSE '' END,
    name = sqlc.arg(name),
    provider_kind = sqlc.arg(provider_kind),
    acme_provider = sqlc.arg(acme_provider),
    custom_acme_url = sqlc.arg(custom_acme_url),
    challenge_type = sqlc.arg(challenge_type),
    domains_json = sqlc.arg(domains_json),
    metadata_json = sqlc.arg(metadata_json),
    consumer_id = sqlc.arg(consumer_id),
    profile_id = sqlc.arg(profile_id),
    issuer_id = sqlc.arg(issuer_id),
    key_exposed = sqlc.arg(key_exposed),
    renewal_enabled = sqlc.arg(renewal_enabled),
    sunset_at = sqlc.arg(sunset_at),
    renewal_lead_seconds = sqlc.arg(renewal_lead_seconds),
    updated_at = sqlc.arg(updated_at),
    revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: LockCertificate :execrows
-- Makes other transactions that do the same wait until this one ends.
UPDATE certificates SET name = name WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: ClearKeyExposed :exec
-- Raises the revision, so that an update based on the old state cannot set the mark again.
UPDATE certificates SET key_exposed = 0, revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND key_exposed = 1;

-- name: CountNameConflicts :one
SELECT COUNT(*) FROM certificates WHERE name_conflict <> '';

-- name: DeleteCertificate :execrows
DELETE FROM certificates WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: SetCertificateStatus :execrows
-- Never ends the status 'revoked'.
UPDATE certificates SET status = sqlc.arg(status), updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND (status <> 'revoked' OR sqlc.arg(status) = 'revoked');

-- name: ReopenCertificate :exec
UPDATE certificates SET status = 'pending_validation', updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND status = 'revoked';

-- name: SetKeyExposed :exec
-- Raises the revision, like ClearKeyExposed.
UPDATE certificates SET key_exposed = 1, revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND key_exposed = 0;

-- name: MarkCertificateIssued :exec
UPDATE certificates SET status = 'issued', updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: RepairAbandonedRenewals :execrows
-- Covers every tenant. Clears what a worker that died left behind: its lock, and the status 'renewing'.
UPDATE certificates SET
    status = CASE
        WHEN status <> 'renewing' THEN status
        WHEN EXISTS (
            SELECT 1 FROM certificate_versions v WHERE v.tenant_id = certificates.tenant_id AND v.certificate_id = certificates.id
        ) THEN 'issued'
        ELSE 'failed'
    END,
    renewal_started_at = NULL,
    updated_at = sqlc.arg(updated_at)
WHERE (renewal_started_at IS NULL AND status = 'renewing') OR renewal_started_at < sqlc.arg(stale_before);

-- name: ClaimCertificateRenewal :execrows
-- Takes the certificate's lock unless another worker holds one newer than stale_before.
UPDATE certificates SET
    renewal_started_at = sqlc.arg(started_at),
    updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id)
  AND (renewal_started_at IS NULL OR renewal_started_at < sqlc.arg(stale_before));

-- name: ExtendCertificateRenewal :execrows
-- A lock is identified by the fraction of a second in its value, such as '.123456789'; see lockID in Go.
UPDATE certificates SET renewal_started_at = sqlc.arg(extend_to)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id)
  AND substr(renewal_started_at, 20, 10) = CAST(sqlc.arg(lock) AS TEXT);

-- name: StartCertificateRenewal :execrows
UPDATE certificates SET
    status = 'renewing',
    renewal_failures = sqlc.arg(failures),
    renewal_next_attempt_at = sqlc.arg(next_attempt_at),
    updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND status <> 'revoked'
  AND substr(renewal_started_at, 20, 10) = CAST(sqlc.arg(lock) AS TEXT);

-- name: UncountCertificateRenewal :exec
UPDATE certificates SET renewal_failures = sqlc.arg(failures), renewal_next_attempt_at = NULL
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND status = 'renewing'
  AND substr(renewal_started_at, 20, 10) = CAST(sqlc.arg(lock) AS TEXT);

-- name: ClearCertificateFailures :exec
UPDATE certificates SET renewal_failures = 0, renewal_next_attempt_at = NULL
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: FinishCertificateRenewal :execrows
-- Releases the lock and stores the outcome, unless the lock was lost. Never ends the status 'revoked'.
UPDATE certificates SET
    status = CASE WHEN status = 'revoked' OR CAST(sqlc.arg(status) AS TEXT) = '' THEN status ELSE CAST(sqlc.arg(status) AS TEXT) END,
    renewal_started_at = NULL,
    renewal_failures = sqlc.arg(failures),
    renewal_next_attempt_at = sqlc.arg(next_attempt_at),
    updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id)
  AND substr(renewal_started_at, 20, 10) = CAST(sqlc.arg(lock) AS TEXT);

-- name: ListCertificateDestinations :many
SELECT certificate_id, destination_id, path FROM certificate_destinations
WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY certificate_id, destination_id;

-- name: ListDestinationsOfCertificate :many
SELECT destination_id, path FROM certificate_destinations
WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id) ORDER BY destination_id;

-- name: InsertCertificateDestination :exec
INSERT INTO certificate_destinations (tenant_id, certificate_id, destination_id, path)
VALUES (sqlc.arg(tenant_id), sqlc.arg(certificate_id), sqlc.arg(destination_id), sqlc.arg(path));

-- name: DeleteCertificateDestinations :exec
DELETE FROM certificate_destinations WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id);

-- name: TenantCertificateStats :many
SELECT provider_kind, status,
       COALESCE(acme_provider, '') AS acme_provider,
       COALESCE(challenge_type, '') AS challenge_type,
       COUNT(*) AS cnt
FROM certificates
WHERE tenant_id = sqlc.arg(tenant_id)
GROUP BY provider_kind, status, acme_provider, challenge_type;

-- name: AllCertificateStats :many
-- Covers every tenant.
SELECT provider_kind, status,
       COALESCE(acme_provider, '') AS acme_provider,
       COALESCE(challenge_type, '') AS challenge_type,
       COUNT(*) AS cnt
FROM certificates
GROUP BY provider_kind, status, acme_provider, challenge_type;

-- name: ListRenewalCandidates :many
-- Covers every tenant. 'renewing' is included so that work abandoned by a crash is retried once its lock is
-- stale. Whether renewal is due is decided in Go.
-- What an internal CA signed for a CSR is left out, because renewing it needs another CSR.
SELECT c.tenant_id, c.id, c.status, c.provider_kind, c.acme_provider, c.custom_acme_url, c.issuer_id, c.sunset_at, c.renewal_lead_seconds,
       c.renewal_started_at, c.renewal_next_attempt_at, p.renewal_lead_seconds AS profile_lead_seconds,
       v.id AS version_id, v.not_before, v.not_after, v.renew_after, v.renew_check_at,
       v.provider_kind AS version_kind, v.acme_provider AS version_provider, v.custom_acme_url AS version_url, v.created_at AS version_created_at
FROM certificates c
INNER JOIN certificate_versions v ON v.tenant_id = c.tenant_id AND v.certificate_id = c.id
INNER JOIN (
    SELECT tenant_id, certificate_id, MAX(sequence) AS max_sequence
    FROM certificate_versions
    GROUP BY tenant_id, certificate_id
) latest ON latest.tenant_id = v.tenant_id AND latest.certificate_id = v.certificate_id AND latest.max_sequence = v.sequence
LEFT JOIN profiles p ON p.tenant_id = c.tenant_id AND p.id = c.profile_id
WHERE c.provider_kind IN ('acme', 'internal')
  AND c.renewal_enabled = 1
  AND NOT (v.provider_kind = 'internal' AND v.private_key_pem = '')
  AND c.status <> 'revoked';
