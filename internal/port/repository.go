package port

import (
	"context"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// CertRequestRepository persists certificate requests and related metadata.
type CertRequestRepository interface {
	ListCertRequests(ctx context.Context) ([]domain.CertRequest, error)
	GetCertRequest(ctx context.Context, id uuid.UUID) (*domain.CertRequest, error)
	CreateCertRequest(ctx context.Context, req *domain.CertRequest) error
	UpdateCertRequest(ctx context.Context, req *domain.CertRequest) error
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
