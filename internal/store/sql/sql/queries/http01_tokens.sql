-- name: PutHTTP01Token :exec
INSERT INTO http01_tokens (token, key_auth, created_at)
VALUES (sqlc.arg(token), sqlc.arg(key_auth), sqlc.arg(created_at))
ON CONFLICT (token) DO UPDATE SET key_auth = excluded.key_auth, created_at = excluded.created_at;

-- name: GetHTTP01Token :one
SELECT key_auth FROM http01_tokens WHERE token = sqlc.arg(token);

-- name: DeleteHTTP01Token :exec
DELETE FROM http01_tokens WHERE token = sqlc.arg(token);

-- name: DeleteOldHTTP01Tokens :exec
DELETE FROM http01_tokens WHERE created_at < sqlc.arg(created_at);
