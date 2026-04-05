-- name: UpsertManualCSR :exec
INSERT INTO manual_csrs (request_id, csr_pem, private_key_pem, updated_at)
VALUES (sqlc.arg(request_id), sqlc.arg(csr_pem), sqlc.arg(private_key_pem), sqlc.arg(updated_at))
ON CONFLICT (request_id) DO UPDATE SET
    csr_pem = excluded.csr_pem,
    private_key_pem = excluded.private_key_pem,
    updated_at = excluded.updated_at;

-- name: GetCSRPEM :one
SELECT csr_pem FROM manual_csrs WHERE request_id = sqlc.arg(request_id);

-- name: GetCSRKeyPEM :one
SELECT csr_pem, private_key_pem FROM manual_csrs WHERE request_id = sqlc.arg(request_id);

-- name: UpsertManualCert :exec
INSERT INTO manual_certs (request_id, cert_pem, chain_pem, key_pem, updated_at)
VALUES (sqlc.arg(request_id), sqlc.arg(cert_pem), sqlc.arg(chain_pem), sqlc.arg(key_pem), sqlc.arg(updated_at))
ON CONFLICT (request_id) DO UPDATE SET
    cert_pem = excluded.cert_pem,
    chain_pem = excluded.chain_pem,
    key_pem = excluded.key_pem,
    updated_at = excluded.updated_at;

-- name: GetManualCert :one
SELECT cert_pem, chain_pem, key_pem FROM manual_certs WHERE request_id = sqlc.arg(request_id);
