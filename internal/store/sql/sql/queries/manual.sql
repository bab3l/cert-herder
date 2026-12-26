-- name: UpsertManualCSR :exec
INSERT INTO manual_csrs (tenant_id, certificate_id, csr_pem, private_key_pem, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(certificate_id), sqlc.arg(csr_pem), sqlc.arg(private_key_pem), sqlc.arg(updated_at))
ON CONFLICT (tenant_id, certificate_id) DO UPDATE SET
    csr_pem = excluded.csr_pem,
    private_key_pem = excluded.private_key_pem,
    updated_at = excluded.updated_at;

-- name: GetManualCSR :one
SELECT * FROM manual_csrs WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id);

-- name: UpsertManualCert :exec
INSERT INTO manual_certs (tenant_id, certificate_id, cert_pem, chain_pem, key_pem, updated_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(certificate_id), sqlc.arg(cert_pem), sqlc.arg(chain_pem), sqlc.arg(key_pem), sqlc.arg(updated_at))
ON CONFLICT (tenant_id, certificate_id) DO UPDATE SET
    cert_pem = excluded.cert_pem,
    chain_pem = excluded.chain_pem,
    key_pem = excluded.key_pem,
    updated_at = excluded.updated_at;

-- name: GetManualCert :one
SELECT * FROM manual_certs WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id);
