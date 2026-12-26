-- name: ListDestinations :many
SELECT * FROM destinations WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY name;

-- name: GetDestination :one
SELECT * FROM destinations WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: InsertDestination :exec
INSERT INTO destinations (tenant_id, id, name, type, config_json, secrets, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(name), sqlc.arg(type), sqlc.arg(config_json), sqlc.arg(secrets), sqlc.arg(created_at), sqlc.arg(updated_at));

-- name: UpdateDestination :execrows
UPDATE destinations SET
    name = sqlc.arg(name),
    config_json = sqlc.arg(config_json),
    secrets = sqlc.arg(secrets),
    updated_at = sqlc.arg(updated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: DeleteDestination :execrows
DELETE FROM destinations WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);
