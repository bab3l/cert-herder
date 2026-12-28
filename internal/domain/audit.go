package domain

import (
	"time"

	"github.com/google/uuid"
)

// AuditAction categorizes auditable events. Consumers, issuers, profiles, zones and destinations use
// "<resource type>.create", ".update" and ".delete".
type AuditAction string

const (
	AuditCertCreate      AuditAction = "certificate.create"
	AuditCertUpdate      AuditAction = "certificate.update"
	AuditCertDelete      AuditAction = "certificate.delete"
	AuditCertImport      AuditAction = "certificate.import"
	AuditCertIssuance    AuditAction = "certificate.issuance"
	AuditKeyRead         AuditAction = "certificate.private_key_read"
	AuditRenewalStart    AuditAction = "renewal.start"
	AuditRenewalComplete AuditAction = "renewal.complete"
	AuditRenewalFail     AuditAction = "renewal.fail"
	AuditStorageWrite    AuditAction = "storage.write"
	AuditManualUpload    AuditAction = "manual.upload"
	AuditCSRGenerate     AuditAction = "manual.csr_generate"
	AuditLoginSuccess    AuditAction = "auth.login_success"
	AuditLoginFailure    AuditAction = "auth.login_failure"
	AuditCertRevoke      AuditAction = "certificate.revoke"
	AuditCSRSign         AuditAction = "certificate.csr_sign"
	AuditJobRequest      AuditAction = "job.request"
	AuditTenantCreate    AuditAction = "tenant.create"

	// For CAs of built-in issuers.
	AuditCACreate        AuditAction = "ca.create"
	AuditCACertificate   AuditAction = "ca.certificate_upload"
	AuditCAActivate      AuditAction = "ca.activate"
	AuditCARevoke        AuditAction = "ca.revoke"
	AuditCADelete        AuditAction = "ca.delete"
	AuditCARootKeyExport AuditAction = "ca.root_key_export"
	AuditCARootKeyDelete AuditAction = "ca.root_key_delete"

	AuditCredentialCreate   AuditAction = "credential.create"       // #nosec G101 -- an event name
	AuditCredentialRevoke   AuditAction = "credential.revoke"       // #nosec G101 -- an event name
	AuditCredentialDelete   AuditAction = "credential.delete"       // #nosec G101 -- an event name
	AuditCredentialAuthFail AuditAction = "credential.auth_failure" // #nosec G101 -- an event name
)

// Well-known audit actor strings (not interactive users).
const (
	ActorRenewalScheduler = "renewal-scheduler"
	ActorDelivery         = "delivery"
)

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
