package port

import (
	"context"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// Issuer performs automated issuance (ACME) for a certificate request.
type Issuer interface {
	Issue(ctx context.Context, req *domain.CertRequest) (*IssuedCertificate, error)
	Renew(ctx context.Context, req *domain.CertRequest) (*IssuedCertificate, error)
}

// IssuedCertificate is normalized PEM material after a successful issuance.
type IssuedCertificate struct {
	CertificatePEM []byte
	ChainPEM       []byte
	PrivateKeyPEM  []byte
}

// ManualCertificateManager handles non-ACME certificate lifecycle pieces.
type ManualCertificateManager interface {
	GenerateCSR(ctx context.Context, req *domain.CertRequest, keyType string) (*domain.CSRBundle, error)
	StoreUploaded(ctx context.Context, requestID uuid.UUID, art domain.ManualCertArtifacts) error
	GetArtifacts(ctx context.Context, requestID uuid.UUID) (*domain.ManualCertArtifacts, error)
}

// RenewalScheduler triggers renewals; implementations may enqueue work.
type RenewalScheduler interface {
	Schedule(ctx context.Context, requestID uuid.UUID) error
}

// ACMERenewRunner runs a full ACME renewal for one certificate request (scheduler / triggers).
type ACMERenewRunner interface {
	RenewACME(ctx context.Context, id uuid.UUID) error
}
