-- A version is collected when its key was read or it was delivered to a destination.

-- name: SetVersionDelivered :exec
UPDATE certificate_versions SET delivered_at = sqlc.arg(delivered_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id) AND COALESCE(delivered_at, 0) < sqlc.arg(delivered_at);

-- name: SetVersionKeyRead :execrows
UPDATE certificate_versions SET key_read_at = sqlc.arg(key_read_at)
WHERE tenant_id = sqlc.arg(tenant_id) AND certificate_id = sqlc.arg(certificate_id) AND id = sqlc.arg(id);

-- name: CertificateCollections :many
-- For each certificate with a version: when the current one was collected, and, if it was not but an older one
-- was, when the first version after that one was stored and when that one expires. An empty certificate_id means all.
SELECT c.id AS certificate_id, cur.key_read_at,
       cur.delivered_at,
       CAST(COALESCE(old.not_after, '') AS TEXT) AS collected_not_after,
       CAST(COALESCE(newer.created_at, '') AS TEXT) AS uncollected_since,
       CAST(COALESCE((SELECT MAX(p.not_after) FROM certificate_versions p
           WHERE p.tenant_id = c.tenant_id AND p.certificate_id = c.id AND p.revocation_pending = 1), '') AS TEXT) AS revocation_pending_until
FROM certificates c
INNER JOIN certificate_versions cur ON cur.tenant_id = c.tenant_id AND cur.certificate_id = c.id
    AND cur.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = c.tenant_id AND m.certificate_id = c.id)
LEFT JOIN (
    SELECT v.certificate_id, MAX(v.sequence) AS sequence FROM certificate_versions v
    WHERE v.tenant_id = sqlc.arg(tenant_id) AND (CAST(sqlc.arg(certificate_id) AS TEXT) = '' OR v.certificate_id = sqlc.arg(certificate_id))
      AND (v.key_read_at IS NOT NULL OR v.delivered_at IS NOT NULL)
    GROUP BY v.certificate_id
) l ON l.certificate_id = c.id AND l.sequence < cur.sequence AND cur.private_key_pem <> '' AND c.status <> 'revoked'
LEFT JOIN certificate_versions old ON old.tenant_id = c.tenant_id AND old.certificate_id = l.certificate_id AND old.sequence = l.sequence
LEFT JOIN certificate_versions newer ON newer.tenant_id = c.tenant_id AND newer.certificate_id = l.certificate_id
    AND newer.sequence = (SELECT MIN(n.sequence) FROM certificate_versions n
        WHERE n.tenant_id = c.tenant_id AND n.certificate_id = l.certificate_id AND n.sequence > l.sequence)
WHERE c.tenant_id = sqlc.arg(tenant_id) AND (CAST(sqlc.arg(certificate_id) AS TEXT) = '' OR c.id = sqlc.arg(certificate_id));

-- The query below covers every tenant.

-- name: CountUncollected :one
SELECT COUNT(*) AS total, CAST(COALESCE(MIN(old.not_after), '') AS TEXT) AS first_not_after
FROM (
    SELECT v.tenant_id, v.certificate_id, MAX(v.sequence) AS sequence FROM certificate_versions v
    WHERE v.key_read_at IS NOT NULL OR v.delivered_at IS NOT NULL
    GROUP BY v.tenant_id, v.certificate_id
) l
INNER JOIN certificates c ON c.tenant_id = l.tenant_id AND c.id = l.certificate_id AND c.status <> 'revoked'
INNER JOIN certificate_versions cur ON cur.tenant_id = l.tenant_id AND cur.certificate_id = l.certificate_id
    AND cur.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = l.tenant_id AND m.certificate_id = l.certificate_id)
    AND cur.sequence > l.sequence AND cur.private_key_pem <> ''
INNER JOIN certificate_versions old ON old.tenant_id = l.tenant_id AND old.certificate_id = l.certificate_id AND old.sequence = l.sequence;
