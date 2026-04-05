-- name: CertRequestStats :many
SELECT provider_kind, status,
       COALESCE(acme_provider, '') AS acme_provider,
       COALESCE(challenge_type, '') AS challenge_type,
       COUNT(*) AS cnt
FROM cert_requests
GROUP BY provider_kind, status, acme_provider, challenge_type;
