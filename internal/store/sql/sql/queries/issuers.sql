-- name: ListIssuers :many
SELECT * FROM issuers WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY name;

-- name: GetIssuer :one
SELECT * FROM issuers WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: InsertIssuer :exec
INSERT INTO issuers (tenant_id, id, name, type, config_json, secrets, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(name), sqlc.arg(type), sqlc.arg(config_json), sqlc.arg(secrets), sqlc.arg(created_at), sqlc.arg(updated_at));

-- name: UpdateIssuer :execrows
UPDATE issuers SET
    name = sqlc.arg(name),
    config_json = sqlc.arg(config_json),
    secrets = sqlc.arg(secrets),
    updated_at = sqlc.arg(updated_at),
    revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: DeleteIssuer :execrows
DELETE FROM issuers WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);
