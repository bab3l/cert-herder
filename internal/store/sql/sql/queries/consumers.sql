-- name: ListConsumers :many
SELECT * FROM consumers WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY name;

-- name: GetConsumer :one
SELECT * FROM consumers WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: InsertConsumer :exec
INSERT INTO consumers (tenant_id, id, name, name_patterns_json, created_at, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(name), sqlc.arg(name_patterns_json), sqlc.arg(created_at), sqlc.arg(updated_at));

-- name: UpdateConsumer :execrows
UPDATE consumers SET
    name = sqlc.arg(name),
    name_patterns_json = sqlc.arg(name_patterns_json),
    updated_at = sqlc.arg(updated_at),
    revision = revision + 1
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: DeleteConsumer :execrows
DELETE FROM consumers WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: ListConsumerProfiles :many
SELECT consumer_id, profile_id FROM consumer_profiles WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY consumer_id, profile_id;

-- name: InsertConsumerProfile :exec
INSERT INTO consumer_profiles (tenant_id, consumer_id, profile_id) VALUES (sqlc.arg(tenant_id), sqlc.arg(consumer_id), sqlc.arg(profile_id));

-- name: DeleteConsumerProfiles :exec
DELETE FROM consumer_profiles WHERE tenant_id = sqlc.arg(tenant_id) AND consumer_id = sqlc.arg(consumer_id);

-- name: ListConsumerIssuers :many
SELECT consumer_id, issuer_id FROM consumer_issuers WHERE tenant_id = sqlc.arg(tenant_id) ORDER BY consumer_id, issuer_id;

-- name: InsertConsumerIssuer :exec
INSERT INTO consumer_issuers (tenant_id, consumer_id, issuer_id) VALUES (sqlc.arg(tenant_id), sqlc.arg(consumer_id), sqlc.arg(issuer_id));

-- name: DeleteConsumerIssuers :exec
DELETE FROM consumer_issuers WHERE tenant_id = sqlc.arg(tenant_id) AND consumer_id = sqlc.arg(consumer_id);

-- name: LockConsumer :execrows
-- Fails if it was changed since it was read, and otherwise keeps it unchanged until the transaction ends.
UPDATE consumers SET name = name
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND revision = sqlc.arg(revision);

-- name: CountConsumerPaths :one
SELECT COUNT(*) FROM certificate_destinations d
INNER JOIN certificates c ON c.tenant_id = d.tenant_id AND c.id = d.certificate_id
WHERE c.tenant_id = sqlc.arg(tenant_id) AND c.consumer_id = sqlc.arg(consumer_id);
