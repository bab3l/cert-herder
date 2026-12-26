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
    updated_at = sqlc.arg(updated_at),
    revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: DeleteDestination :execrows
DELETE FROM destinations WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: LockDestination :execrows
-- Fails if it was changed since it was read, and otherwise keeps it unchanged until the transaction ends.
UPDATE destinations SET name = name
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: CountDestinationPaths :one
SELECT COUNT(*) FROM certificate_destinations
WHERE tenant_id = sqlc.arg(tenant_id) AND destination_id = sqlc.arg(destination_id);
