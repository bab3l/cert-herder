-- name: LockTenant :execrows
-- Makes other imports, new versions and revocations of the tenant wait until this transaction ends. Must come
-- before the lock of a certificate.
UPDATE tenants SET name = name WHERE id = sqlc.arg(id);

-- name: ListVersionsByFingerprint :many
SELECT * FROM certificate_versions
WHERE tenant_id = sqlc.arg(tenant_id) AND fingerprint = sqlc.arg(fingerprint)
ORDER BY created_at, id;

-- name: CountVersionsByFingerprint :one
SELECT COUNT(*) FROM certificate_versions
WHERE tenant_id = sqlc.arg(tenant_id) AND fingerprint = sqlc.arg(fingerprint);

-- name: SetCertificateUploaded :execrows
UPDATE certificates SET
    status = sqlc.arg(status),
    key_exposed = sqlc.arg(key_exposed),
    updated_at = sqlc.arg(updated_at),
    revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);
