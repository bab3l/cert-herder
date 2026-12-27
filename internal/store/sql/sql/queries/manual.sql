-- name: UpsertManualCSR :exec
INSERT INTO manual_csrs (tenant_id, certificate_id, csr_pem, private_key_pem, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(certificate_id), sqlc.arg(csr_pem), sqlc.arg(private_key_pem), sqlc.arg(updated_at))
ON CONFLICT (tenant_id, certificate_id) DO UPDATE SET
    csr_pem = excluded.csr_pem,
    private_key_pem = excluded.private_key_pem,
    updated_at = excluded.updated_at;

-- name: GetManualCSR :one
SELECT * FROM manual_csrs WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id);
