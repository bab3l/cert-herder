-- name: ListDNSZones :many
SELECT * FROM dns_zones WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY domain;

-- name: GetDNSZone :one
SELECT * FROM dns_zones WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: InsertDNSZone :exec
INSERT INTO dns_zones (tenant_id, id, provider, domain, hosted_zone_id, region, role_arn, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(provider), sqlc.arg(domain), sqlc.arg(hosted_zone_id), sqlc.arg(region), sqlc.arg(role_arn), sqlc.arg(created_at), sqlc.arg(updated_at));

-- name: UpdateDNSZone :execrows
UPDATE dns_zones SET
    domain = sqlc.arg(domain),
    hosted_zone_id = sqlc.arg(hosted_zone_id),
    region = sqlc.arg(region),
    role_arn = sqlc.arg(role_arn),
    updated_at = sqlc.arg(updated_at),
    revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: DeleteDNSZone :execrows
DELETE FROM dns_zones WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);
