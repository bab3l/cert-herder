-- +goose Up
-- Earlier versions stored the whole path of each request with a wrong API key.
UPDATE audit_events SET resource_id = substr(resource_id, 1, 200)
WHERE action = 'credential.auth_failure' AND length(resource_id) > 200;

-- The newest refusals and the newest other events are looked up separately, and either can be few among very many of the other.
CREATE INDEX idx_audit_events_refused ON audit_events (tenant_id, created_at DESC)
WHERE action IN ('credential.auth_failure', 'auth.login_failure');
CREATE INDEX idx_audit_events_others ON audit_events (tenant_id, created_at DESC)
WHERE action NOT IN ('credential.auth_failure', 'auth.login_failure');

-- +goose Down
DROP INDEX idx_audit_events_others;
DROP INDEX idx_audit_events_refused;
