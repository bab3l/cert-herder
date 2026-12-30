-- name: InsertAuditEvent :exec
INSERT INTO audit_events (tenant_id, id, actor, action, resource_type, resource_id, details_json, created_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(actor), sqlc.arg(action), sqlc.arg(resource_type), sqlc.arg(resource_id), sqlc.arg(details_json), sqlc.arg(created_at))
ON CONFLICT (tenant_id, id) DO NOTHING;

-- name: ListRecentAuditEvents :many
SELECT * FROM audit_events WHERE tenant_id = sqlc.arg(tenant_id)
AND action NOT IN ('credential.auth_failure', 'auth.login_failure')
ORDER BY created_at DESC LIMIT sqlc.arg(row_limit);

-- name: ListRecentRefusals :many
SELECT * FROM audit_events WHERE tenant_id = sqlc.arg(tenant_id)
AND action IN ('credential.auth_failure', 'auth.login_failure')
ORDER BY created_at DESC LIMIT sqlc.arg(row_limit);
