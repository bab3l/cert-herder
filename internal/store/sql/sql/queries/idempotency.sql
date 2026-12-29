-- name: InsertIdempotentRequest :execrows
INSERT INTO idempotent_requests (tenant_id, id, credential_id, idempotency_key, request, locked_by, locked_until, expires_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(credential_id), sqlc.arg(idempotency_key), sqlc.arg(request), sqlc.arg(locked_by), sqlc.arg(locked_until), sqlc.arg(expires_at))
ON CONFLICT (tenant_id, credential_id, idempotency_key) DO NOTHING;

-- name: GetIdempotentRequest :one
SELECT * FROM idempotent_requests
WHERE tenant_id = sqlc.arg(tenant_id) AND credential_id = sqlc.arg(credential_id) AND idempotency_key = sqlc.arg(idempotency_key);

-- name: SizeOfIdempotentRequests :one
SELECT CAST(COALESCE(SUM(octet_length(request) + octet_length(answer)), 0) AS BIGINT) AS size FROM idempotent_requests
WHERE tenant_id = sqlc.arg(tenant_id) AND credential_id = sqlc.arg(credential_id) AND expires_at > sqlc.arg(now);

-- name: TakeIdempotentRequest :execrows
-- Only one of several waiting repeats finds the holder that all of them read.
UPDATE idempotent_requests SET locked_by = sqlc.arg(locked_by), locked_until = sqlc.arg(locked_until)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND locked_by = sqlc.arg(former_holder) AND locked_until <= sqlc.arg(now) AND answer = '';

-- name: SetIdempotentRequest :execrows
UPDATE idempotent_requests SET request = sqlc.arg(request)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by);

-- name: AnswerIdempotentRequest :execrows
UPDATE idempotent_requests SET answer = sqlc.arg(answer), locked_until = 0
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by);

-- name: ReleaseIdempotentRequest :exec
UPDATE idempotent_requests SET locked_until = 0
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by);

-- name: DeleteIdempotentRequest :exec
DELETE FROM idempotent_requests
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND locked_by = sqlc.arg(locked_by) AND answer = '';

-- name: DeleteExpiredIdempotentRequests :execrows
-- One that is being worked on stays until its lock ends.
DELETE FROM idempotent_requests WHERE expires_at <= sqlc.arg(now) AND locked_until <= sqlc.arg(now);
