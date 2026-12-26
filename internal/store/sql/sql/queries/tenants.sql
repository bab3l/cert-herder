-- name: ListTenants :many
SELECT * FROM tenants ORDER BY created_at, id;

-- name: InsertTenant :exec
INSERT INTO tenants (id, name, created_at)
VALUES (sqlc.arg(id), sqlc.arg(name), sqlc.arg(created_at));
