-- name: InsertCertificateVersion :exec
INSERT INTO certificate_versions (tenant_id, id, certificate_id, sequence, not_before, not_after, leaf_pem, chain_pem, private_key_pem, provider_kind, acme_provider, custom_acme_url, challenge_type, fingerprint, serial, public_key_hash, renew_after, created_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(certificate_id), sqlc.arg(sequence), sqlc.arg(not_before), sqlc.arg(not_after), sqlc.arg(leaf_pem), sqlc.arg(chain_pem), sqlc.arg(private_key_pem), sqlc.arg(provider_kind), sqlc.arg(acme_provider), sqlc.arg(custom_acme_url), sqlc.arg(challenge_type), sqlc.arg(fingerprint), sqlc.arg(serial), sqlc.arg(public_key_hash), sqlc.arg(renew_after), sqlc.arg(created_at));

-- name: NextVersionSequence :one
SELECT CAST(COALESCE(MAX(sequence), 0) + 1 AS BIGINT) AS next FROM certificate_versions
WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id);

-- name: ListCertificateVersions :many
SELECT * FROM certificate_versions
WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id)
ORDER BY sequence DESC;

-- name: GetLatestVersion :one
SELECT * FROM certificate_versions
WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id)
ORDER BY sequence DESC LIMIT 1;

-- name: GetCertificateVersion :one
SELECT * FROM certificate_versions
WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id) AND id = sqlc.arg(id);

-- name: SetVersionRenewAfter :execrows
UPDATE certificate_versions SET renew_after = sqlc.arg(renew_after), renew_check_at = sqlc.arg(renew_check_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: ListVersionsWithoutIdentity :many
SELECT tenant_id, id, leaf_pem FROM certificate_versions WHERE (fingerprint = '' OR public_key_hash = '') AND leaf_pem <> '';

-- name: SetVersionIdentity :exec
UPDATE certificate_versions SET fingerprint = sqlc.arg(fingerprint), serial = sqlc.arg(serial), public_key_hash = sqlc.arg(public_key_hash)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: MarkVersionRevoked :exec
-- Keeps the time and reason of the first revocation.
UPDATE certificate_versions SET revoked_at = sqlc.arg(revoked_at), revocation_reason = sqlc.arg(revocation_reason), revocation_pending = 0
WHERE tenant_id = sqlc.arg(tenant_id) AND fingerprint = sqlc.arg(fingerprint) AND fingerprint <> '' AND revoked_at IS NULL;

-- name: SetRevocationPending :exec
UPDATE certificate_versions SET revocation_pending = 1 WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: InsertCompromisedKey :exec
INSERT INTO compromised_keys (tenant_id, public_key_hash, created_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(public_key_hash), sqlc.arg(created_at))
ON CONFLICT DO NOTHING;

-- name: CountCompromisedKeys :one
SELECT COUNT(*) FROM compromised_keys WHERE tenant_id = sqlc.arg(tenant_id) AND public_key_hash = sqlc.arg(public_key_hash);

-- name: ListCertificatesWith :many
-- Those with a version that is this certificate, or has this key. In a fixed order, for taking their locks.
SELECT DISTINCT certificate_id FROM certificate_versions
WHERE tenant_id = sqlc.arg(tenant_id) AND ((fingerprint = sqlc.arg(fingerprint) AND fingerprint <> '') OR (public_key_hash = sqlc.arg(public_key_hash) AND public_key_hash <> ''))
ORDER BY certificate_id;
