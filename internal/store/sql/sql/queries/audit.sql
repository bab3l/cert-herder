-- name: InsertAuditEvent :exec
INSERT INTO audit_events (id, actor, action, resource_type, resource_id, details_json, created_at)
VALUES (sqlc.arg(id), sqlc.arg(actor), sqlc.arg(action), sqlc.arg(resource_type), sqlc.arg(resource_id), sqlc.arg(details_json), sqlc.arg(created_at));

-- name: ListRecentAuditEvents :many
SELECT id, actor, action, resource_type, resource_id, details_json, created_at
FROM audit_events
ORDER BY created_at DESC
LIMIT sqlc.arg(row_limit);
