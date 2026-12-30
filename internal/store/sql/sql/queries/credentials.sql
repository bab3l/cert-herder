-- name: InsertCredential :exec
INSERT INTO credentials (tenant_id, id, name, key_id, secret_hash, role, consumer_id, expires_at, created_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(name), sqlc.arg(key_id), sqlc.arg(secret_hash), sqlc.arg(role), sqlc.arg(consumer_id), sqlc.arg(expires_at), sqlc.arg(created_at));

-- name: ListCredentials :many
SELECT * FROM credentials WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY created_at DESC;

-- name: DeleteCredential :execrows
DELETE FROM credentials WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: RevokeCredential :execrows
UPDATE credentials SET revoked_at = sqlc.arg(revoked_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revoked_at IS NULL;

-- name: GetCredentialByKeyID :one
-- The key ID is what identifies the tenant, so this looks in all of them.
SELECT * FROM credentials WHERE key_id = sqlc.arg(key_id);

-- name: ReplaceSecretHash :exec
UPDATE credentials SET secret_hash = sqlc.arg(new_hash)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND secret_hash = sqlc.arg(old_hash) AND revoked_at IS NULL;

-- name: InsertBootstrappedKey :execrows
INSERT INTO bootstrapped_keys (tenant_id, key_id) VALUES (sqlc.arg(tenant_id), sqlc.arg(key_id))
ON CONFLICT DO NOTHING;
