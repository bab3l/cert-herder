package port

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// LatestIssuanceReader loads the most recent issuance for a request (e.g. ACME renew key material).
type LatestIssuanceReader interface {
	GetLatestIssuance(ctx context.Context, requestID uuid.UUID) (*domain.CertificateIssuance, error)
}

// CertRequestRepository persists certificate requests and related metadata.
type CertRequestRepository interface {
	ListCertRequests(ctx context.Context) ([]domain.CertRequest, error)
	GetCertRequest(ctx context.Context, id uuid.UUID) (*domain.CertRequest, error)
	CreateCertRequest(ctx context.Context, req *domain.CertRequest) error
	UpdateCertRequest(ctx context.Context, req *domain.CertRequest) error
	SetStatus(ctx context.Context, requestID uuid.UUID, status domain.CertRequestStatus) error
	CertRequestStats(ctx context.Context) (domain.CertRequestStatsSnapshot, error)
	GetLatestIssuance(ctx context.Context, requestID uuid.UUID) (*domain.CertificateIssuance, error)
	InsertCertificateIssuance(ctx context.Context, iss *domain.CertificateIssuance) error
	ListACMERenewalScanRows(ctx context.Context) ([]domain.ACMERenewalScanRow, error)
	// ClaimRenewal takes the per-request issuance lock; false means another worker holds it.
	ClaimRenewal(ctx context.Context, requestID uuid.UUID, startedAt, staleBefore time.Time) (bool, error)
	// FinishRenewal releases the lock taken at startedAt and stores retry state.
	FinishRenewal(ctx context.Context, requestID uuid.UUID, startedAt time.Time, failures int, nextAttempt *time.Time) error
}

// ACMEAccountRepository stores encrypted ACME account private keys per CA directory (+ optional EAB kid).
type ACMEAccountRepository interface {
	GetACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string) (id uuid.UUID, enc []byte, err error)
	SaveACMEAccountKeyEnc(ctx context.Context, directoryURL, eabKID string, enc []byte) error
}

// AuditRepository records auditable events.
type AuditRepository interface {
	Append(ctx context.Context, ev *domain.AuditEvent) error
	ListRecent(ctx context.Context, limit int) ([]domain.AuditEvent, error)
}

// ManualCSRStore keeps PEM CSRs (and generated private keys) for manual workflows.
type ManualCSRStore interface {
	SaveCSR(ctx context.Context, requestID uuid.UUID, csrPEM, keyPEM []byte) error
	GetCSR(ctx context.Context, requestID uuid.UUID) ([]byte, error)
}

// APIKeyRepository persists API keys for /api/v1 authentication.
type APIKeyRepository interface {
	CreateAPIKey(ctx context.Context, name string, expiresAt time.Time) (plaintext string, meta domain.APIKey, err error)
	ListAPIKeys(ctx context.Context) ([]domain.APIKey, error)
	RevokeAPIKey(ctx context.Context, id uuid.UUID) error
	ValidateAPIKey(ctx context.Context, rawKey string) (*domain.APIKeyPrincipal, error)
}
