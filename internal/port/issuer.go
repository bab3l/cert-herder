package port

import (
	"context"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// Issuer performs automated issuance (ACME) for a certificate.
type Issuer interface {
	Issue(ctx context.Context, cert *domain.Certificate) (*IssuedCertificate, error)
	Renew(ctx context.Context, cert *domain.Certificate) (*IssuedCertificate, error)
}

// IssuedCertificate is normalized PEM material after a successful issuance.
type IssuedCertificate struct {
	CertificatePEM []byte
	ChainPEM       []byte
	PrivateKeyPEM  []byte
}

// ManualCertificateManager handles non-ACME certificate lifecycle pieces.
type ManualCertificateManager interface {
	GenerateCSR(ctx context.Context, cert *domain.Certificate, keyType string) (*domain.CSRBundle, error)
	StoreUploaded(ctx context.Context, certificateID uuid.UUID, art domain.ManualCertArtifacts) error
	GetArtifacts(ctx context.Context, certificateID uuid.UUID) (*domain.ManualCertArtifacts, error)
}
