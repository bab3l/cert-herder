package domain

import (
	"time"

	"github.com/google/uuid"
)

// AuditAction categorizes auditable events.
type AuditAction string

const (
	AuditAPIRequest      AuditAction = "api.request"
	AuditCertCreate      AuditAction = "cert_request.create"
	AuditCertUpdate      AuditAction = "cert_request.update"
	AuditCertIssuance    AuditAction = "cert_request.issuance"
	AuditRenewalStart    AuditAction = "renewal.start"
	AuditRenewalComplete AuditAction = "renewal.complete"
	AuditRenewalFail     AuditAction = "renewal.fail"
	AuditStorageWrite    AuditAction = "storage.write"
	AuditManualUpload    AuditAction = "manual.upload"
	AuditCSRGenerate     AuditAction = "manual.csr_generate"
	AuditLoginSuccess    AuditAction = "auth.login_success"
	AuditLoginFailure    AuditAction = "auth.login_failure"
	AuditAPIKeyCreate    AuditAction = "api_key.create"       // #nosec G101 -- audit action label, not a credential
	AuditAPIKeyRevoke    AuditAction = "api_key.revoke"       // #nosec G101
	AuditAPIKeyAuthFail  AuditAction = "api_key.auth_failure" // #nosec G101
)

// Well-known audit actor strings (not interactive users).
const ActorRenewalScheduler = "renewal-scheduler"

// AuditEvent is an append-only record for compliance and operations.
type AuditEvent struct {
	ID           uuid.UUID
	Actor        string
	Action       AuditAction
	ResourceType string
	ResourceID   string
	Details      map[string]string
	CreatedAt    time.Time
}
