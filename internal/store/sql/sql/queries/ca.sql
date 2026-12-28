-- name: ListAuthorities :many
SELECT * FROM ca_authorities WHERE tenant_id = sqlc.arg(tenant_id) AND issuer_id = sqlc.arg(issuer_id) ORDER BY created_at, root DESC, id;

-- name: GetAuthority :one
SELECT * FROM ca_authorities WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: CountIssuedByAuthority :many
SELECT i.authority_id, COUNT(*) AS total,
       CAST(SUM(CASE WHEN i.not_after > sqlc.arg(now) THEN 1 ELSE 0 END) AS BIGINT) AS unexpired
FROM ca_issued i
INNER JOIN ca_authorities a ON a.tenant_id = i.tenant_id AND a.id = i.authority_id
WHERE i.tenant_id = sqlc.arg(tenant_id) AND a.issuer_id = sqlc.arg(issuer_id)
GROUP BY i.authority_id;

-- name: InsertAuthority :exec
INSERT INTO ca_authorities (tenant_id, id, issuer_id, root, root_id, state, public_key_hash, subject, imported, private_key, csr_pem, certificate_pem, chain_pem, not_before, not_after, created_at, crl_id)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(issuer_id), sqlc.arg(root), sqlc.arg(root_id), sqlc.arg(state), sqlc.arg(public_key_hash), sqlc.arg(subject), sqlc.arg(imported), sqlc.arg(private_key), sqlc.arg(csr_pem), sqlc.arg(certificate_pem), sqlc.arg(chain_pem), sqlc.arg(not_before), sqlc.arg(not_after), sqlc.arg(created_at), sqlc.arg(crl_id));

-- name: CompleteAuthority :execrows
UPDATE ca_authorities SET
    state = 'ready', subject = sqlc.arg(subject), certificate_pem = sqlc.arg(certificate_pem), chain_pem = sqlc.arg(chain_pem),
    not_before = sqlc.arg(not_before), not_after = sqlc.arg(not_after)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND state = 'pending';

-- name: LockIssuer :execrows
-- Makes other changes of the issuer's CAs wait until this transaction ends.
UPDATE issuers SET name = name WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: RetireActiveAuthority :exec
UPDATE ca_authorities SET state = 'retired', retired_at = sqlc.arg(retired_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND issuer_id = sqlc.arg(issuer_id) AND state = 'active';

-- name: ActivateAuthority :execrows
UPDATE ca_authorities SET state = 'active', activated_at = sqlc.arg(activated_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND issuer_id = sqlc.arg(issuer_id) AND id = sqlc.arg(id) AND root = 0 AND state = 'ready';

-- name: LockAuthority :execrows
-- Makes other transactions that change the CA, or sign with it, wait until this one ends.
UPDATE ca_authorities SET state = state WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: LockSigningAuthority :execrows
-- Finds the CA only as long as it may sign.
UPDATE ca_authorities SET state = state
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND private_key <> '' AND (state = 'active' OR root = 1);

-- name: InsertIssued :exec
INSERT INTO ca_issued (tenant_id, authority_id, serial, fingerprint, public_key_hash, certificate_id, names_json, not_before, not_after, created_at)
VALUES (sqlc.arg(tenant_id), sqlc.arg(authority_id), sqlc.arg(serial), sqlc.arg(fingerprint), sqlc.arg(public_key_hash), sqlc.arg(certificate_id), sqlc.arg(names_json), sqlc.arg(not_before), sqlc.arg(not_after), sqlc.arg(created_at));

-- name: ListIssued :many
SELECT i.* FROM ca_issued i
INNER JOIN ca_authorities a ON a.tenant_id = i.tenant_id AND a.id = i.authority_id
WHERE i.tenant_id = sqlc.arg(tenant_id) AND a.issuer_id = sqlc.arg(issuer_id) AND i.not_after > sqlc.arg(now)
ORDER BY i.created_at DESC, i.serial;

-- name: FindIssued :many
SELECT * FROM ca_issued WHERE tenant_id = sqlc.arg(tenant_id) AND serial = sqlc.arg(serial);

-- name: ListIssuedWithKey :many
-- Without the certificates of CAs.
SELECT * FROM ca_issued
WHERE tenant_id = sqlc.arg(tenant_id) AND public_key_hash = sqlc.arg(public_key_hash) AND public_key_hash <> '' AND certificate_id <> '' AND not_after > sqlc.arg(now);

-- name: GetIssued :one
SELECT * FROM ca_issued WHERE tenant_id = sqlc.arg(tenant_id) AND authority_id = sqlc.arg(authority_id) AND serial = sqlc.arg(serial);

-- name: RevokeIssued :execrows
UPDATE ca_issued SET revoked_at = sqlc.arg(revoked_at), revocation_reason = sqlc.arg(revocation_reason)
WHERE tenant_id = sqlc.arg(tenant_id) AND authority_id = sqlc.arg(authority_id) AND serial = sqlc.arg(serial) AND revoked_at IS NULL;

-- name: RevokeAuthority :execrows
UPDATE ca_authorities SET
    state = 'retired', retired_at = COALESCE(retired_at, sqlc.arg(revoked_at)),
    revoked_at = sqlc.arg(revoked_at), revocation_reason = sqlc.arg(revocation_reason)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND root = 0 AND state <> 'pending' AND revoked_at IS NULL;

-- name: MarkCRLDue :exec
UPDATE ca_authorities SET crl_due_at = 0 WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: ClaimCRL :execrows
-- The row stays locked until the transaction ends, so another replica finds the next CRL not due any more.
UPDATE ca_authorities SET crl_due_at = crl_due_at
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND private_key <> '' AND state <> 'pending' AND crl_due_at <= sqlc.arg(now);

-- name: ListRevoked :many
SELECT serial, revoked_at, revocation_reason FROM ca_issued
WHERE tenant_id = sqlc.arg(tenant_id) AND authority_id = sqlc.arg(authority_id) AND revoked_at IS NOT NULL AND not_after > sqlc.arg(expired_before)
ORDER BY revoked_at, serial;

-- name: StoreCRL :exec
UPDATE ca_authorities SET crl_number = sqlc.arg(crl_number), crl_der = sqlc.arg(crl_der), crl_next_update = sqlc.arg(crl_next_update), crl_due_at = sqlc.arg(crl_due_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: ClearAuthorityKey :execrows
UPDATE ca_authorities SET private_key = '' WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND root = 1 AND private_key <> '';

-- name: MarkKeyExported :execrows
UPDATE ca_authorities SET key_exported_at = sqlc.arg(key_exported_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND root = 1 AND private_key <> '' AND key_exported_at IS NULL;

-- name: DeleteIssued :exec
DELETE FROM ca_issued WHERE tenant_id = sqlc.arg(tenant_id) AND authority_id = sqlc.arg(authority_id);

-- name: DeleteAuthority :execrows
DELETE FROM ca_authorities WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id);

-- name: CountAuthoritiesOfRoot :one
SELECT COUNT(*) FROM ca_authorities WHERE tenant_id = sqlc.arg(tenant_id) AND root_id = sqlc.arg(root_id);

-- name: ListDueCRLs :many
-- Covers every tenant.
SELECT tenant_id, id FROM ca_authorities
WHERE private_key <> '' AND state <> 'pending' AND crl_due_at <= sqlc.arg(now) AND not_after > sqlc.arg(now)
ORDER BY crl_due_at;

-- name: GetCRL :one
-- Covers every tenant, because whoever asks does not say for whom.
SELECT crl_der FROM ca_authorities WHERE crl_id = sqlc.arg(crl_id);

-- name: CountAuthorities :many
-- Covers every tenant.
SELECT a.id, a.root, a.state, a.not_before, a.not_after, a.crl_next_update, a.private_key <> '' AS has_key,
       (SELECT COUNT(*) FROM ca_issued i WHERE i.tenant_id = a.tenant_id AND i.authority_id = a.id) AS issued
FROM ca_authorities a
WHERE a.state <> 'pending'
ORDER BY a.id;

-- name: CountAuthoritiesWithKey :one
-- Covers every tenant, because a CA key may be used by one only.
SELECT COUNT(*) FROM ca_authorities WHERE public_key_hash = sqlc.arg(public_key_hash) AND tenant_id <> sqlc.arg(not_tenant_id);

-- name: CountOwnAuthoritiesWithKey :one
SELECT COUNT(*) FROM ca_authorities WHERE public_key_hash = sqlc.arg(public_key_hash) AND tenant_id = sqlc.arg(tenant_id);
