-- name: UpsertDelivery :exec
INSERT INTO deliveries (tenant_id, id, version_id, destination_id, state, revision, last_error, delivered_at, path, destination_revision, checked_at, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(version_id), sqlc.arg(destination_id), sqlc.arg(state), sqlc.arg(revision), sqlc.arg(last_error), sqlc.arg(delivered_at), sqlc.arg(path), sqlc.arg(destination_revision), sqlc.arg(checked_at), sqlc.arg(created_at), sqlc.arg(updated_at))
ON CONFLICT (tenant_id, version_id, destination_id) DO UPDATE SET
    state = excluded.state,
    revision = excluded.revision,
    last_error = excluded.last_error,
    delivered_at = excluded.delivered_at,
    path = excluded.path,
    destination_revision = excluded.destination_revision,
    checked_at = excluded.checked_at,
    updated_at = excluded.updated_at;

-- name: GetDelivery :one
SELECT * FROM deliveries
WHERE tenant_id = sqlc.arg(tenant_id) AND version_id = sqlc.arg(version_id) AND destination_id = sqlc.arg(destination_id);

-- name: ListDeliveries :many
SELECT d.* FROM deliveries d
INNER JOIN certificate_versions v ON v.tenant_id = d.tenant_id AND v.id = d.version_id
WHERE d.tenant_id = sqlc.arg(tenant_id) AND v.certificate_id = sqlc.arg(certificate_id)
ORDER BY d.created_at DESC, d.id;
