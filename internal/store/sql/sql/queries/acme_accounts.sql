-- name: GetACMEAccountByDirectory :one
-- Hand-maintained sqlcgen: internal/store/sql/sqlcgen/*/acme_accounts.sql.go
SELECT id, directory_url, eab_kid, account_key_pem_enc, created_at, updated_at
FROM acme_accounts
WHERE directory_url = sqlc.arg(directory_url) AND eab_kid = sqlc.arg(eab_kid);

-- name: InsertACMEAccount :exec
INSERT INTO acme_accounts (id, directory_url, eab_kid, account_key_pem_enc, created_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(directory_url), sqlc.arg(eab_kid), sqlc.arg(account_key_pem_enc), sqlc.arg(created_at), sqlc.arg(updated_at));

-- name: UpdateACMEAccountKey :execrows
UPDATE acme_accounts SET
    account_key_pem_enc = sqlc.arg(account_key_pem_enc),
    updated_at = sqlc.arg(updated_at)
WHERE directory_url = sqlc.arg(directory_url) AND eab_kid = sqlc.arg(eab_kid);
