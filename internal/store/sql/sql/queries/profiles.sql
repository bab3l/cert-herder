-- name: ListProfiles :many
SELECT * FROM profiles WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY name;

-- name: GetProfile :one
SELECT * FROM profiles WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: InsertProfile :exec
INSERT INTO profiles (tenant_id, id, name, usage, key_type, lifetime_seconds, renewal_lead_seconds, reuse_key, name_patterns_json, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(name), sqlc.arg(usage), sqlc.arg(key_type), sqlc.arg(lifetime_seconds), sqlc.arg(renewal_lead_seconds), sqlc.arg(reuse_key), sqlc.arg(name_patterns_json), sqlc.arg(created_at), sqlc.arg(updated_at));

-- name: UpdateProfile :execrows
UPDATE profiles SET
    name = sqlc.arg(name),
    usage = sqlc.arg(usage),
    key_type = sqlc.arg(key_type),
    lifetime_seconds = sqlc.arg(lifetime_seconds),
    renewal_lead_seconds = sqlc.arg(renewal_lead_seconds),
    reuse_key = sqlc.arg(reuse_key),
    name_patterns_json = sqlc.arg(name_patterns_json),
    updated_at = sqlc.arg(updated_at),
    revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: DeleteProfile :execrows
DELETE FROM profiles WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);
