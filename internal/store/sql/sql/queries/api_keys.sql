-- name: InsertAPIKey :exec
INSERT INTO api_keys (id, name, key_id, secret_hash, expires_at, revoked_at, created_at)
VALUES (sqlc.arg(id), sqlc.arg(name), sqlc.arg(key_id), sqlc.arg(secret_hash), sqlc.arg(expires_at), sqlc.arg(revoked_at), sqlc.arg(created_at));

-- name: ListAPIKeys :many
SELECT id, name, key_id, expires_at, revoked_at, created_at
FROM api_keys
ORDER BY created_at DESC;

-- name: RevokeAPIKey :execrows
UPDATE api_keys SET revoked_at = sqlc.arg(revoked_at) WHERE id = sqlc.arg(id) AND revoked_at IS NULL;

-- name: GetAPIKeyByKeyID :one
SELECT id, name, secret_hash, expires_at, revoked_at
FROM api_keys
WHERE key_id = sqlc.arg(key_id);

-- name: CountAPIKeysByKeyID :one
SELECT COUNT(*) FROM api_keys WHERE key_id = sqlc.arg(key_id);
