-- What the web interface shows about many certificates at once. An empty certificate_id means all.

-- name: CertificateOverviews :many
SELECT c.id, c.name, c.domains_json, c.provider_kind, c.status, c.acme_provider, c.custom_acme_url, c.issuer_id, c.key_exposed, c.renewal_enabled,
       c.sunset_at, c.renewal_lead_seconds, c.renewal_started_at, c.renewal_failures, c.renewal_next_attempt_at, p.renewal_lead_seconds AS profile_lead_seconds,
       v.id AS version_id, v.not_before, v.not_after, v.renew_after, v.provider_kind AS version_kind, CAST(CASE WHEN v.private_key_pem = '' THEN 1 ELSE 0 END AS BIGINT) AS keyless, v.acme_provider AS version_provider, v.created_at AS version_created_at
FROM certificates c
LEFT JOIN profiles p ON p.tenant_id = c.tenant_id AND p.id = c.profile_id
LEFT JOIN certificate_versions v ON v.tenant_id = c.tenant_id AND v.certificate_id = c.id
    AND v.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = c.tenant_id AND m.certificate_id = c.id)
WHERE c.tenant_id = sqlc.arg(tenant_id) AND (CAST(sqlc.arg(certificate_id) AS TEXT) = '' OR c.id = sqlc.arg(certificate_id))
ORDER BY c.name, c.id;

-- name: OverviewJobs :many
-- Issuing that is under way or went wrong, oldest first.
SELECT subject_id, state, last_error FROM jobs
WHERE tenant_id = sqlc.arg(tenant_id) AND kind LIKE 'cert.%' AND (state IN ('queued', 'running') OR last_error <> '')
  AND (CAST(sqlc.arg(certificate_id) AS TEXT) = '' OR subject_id = sqlc.arg(certificate_id))
ORDER BY created_at, id;

-- name: OverviewDeliveries :many
-- Where the current version is not as it should be, with what is known about it.
SELECT s.certificate_id, s.destination_id, s.state, s.last_error FROM (
    SELECT cd.certificate_id, cd.destination_id,
           CAST(CASE WHEN d.path = cd.path AND d.destination_revision = dst.revision AND d.state <> 'superseded' THEN d.state ELSE 'pending' END AS TEXT) AS state,
           CAST(CASE WHEN d.path = cd.path AND d.destination_revision = dst.revision AND d.state <> 'superseded' AND d.last_error <> '' THEN d.last_error
                ELSE COALESCE(j.last_error, '') END AS TEXT) AS last_error
    FROM certificate_destinations cd
    INNER JOIN destinations dst ON dst.tenant_id = cd.tenant_id AND dst.id = cd.destination_id
    INNER JOIN certificate_versions v ON v.tenant_id = cd.tenant_id AND v.certificate_id = cd.certificate_id
        AND v.sequence = (SELECT MAX(m.sequence) FROM certificate_versions m WHERE m.tenant_id = cd.tenant_id AND m.certificate_id = cd.certificate_id)
    LEFT JOIN deliveries d ON d.tenant_id = v.tenant_id AND d.version_id = v.id AND d.destination_id = cd.destination_id
    LEFT JOIN jobs j ON j.tenant_id = cd.tenant_id AND j.subject_id = cd.certificate_id AND j.target_id = cd.destination_id AND j.state IN ('queued', 'running')
    WHERE cd.tenant_id = sqlc.arg(tenant_id) AND (CAST(sqlc.arg(certificate_id) AS TEXT) = '' OR cd.certificate_id = sqlc.arg(certificate_id))
) s
WHERE s.state <> 'delivered'
ORDER BY s.certificate_id, s.destination_id;
