package port

import (
	"context"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// Issuer obtains certificates from one CA.
type Issuer interface {
	Issue(ctx context.Context, cert *domain.Certificate) (*IssuedCertificate, error)
	// RenewReplacing is Issue, and also tells the CA which certificate the new one replaces, if possible.
	RenewReplacing(ctx context.Context, cert *domain.Certificate, leafPEM []byte) (*IssuedCertificate, error)
}

// IssuedCertificate is normalized PEM material after a successful issuance.
type IssuedCertificate struct {
	CertificatePEM []byte
	ChainPEM       []byte
	PrivateKeyPEM  []byte
	// DirectoryURL is the ACME directory it was ordered from.
	DirectoryURL string
}

// ManualCertificateManager handles non-ACME certificate lifecycle pieces.
type ManualCertificateManager interface {
	GenerateCSR(ctx context.Context, cert *domain.Certificate, keyType string) (*domain.CSRBundle, error)
	StoreUploaded(ctx context.Context, certificateID uuid.UUID, art domain.ManualCertArtifacts) error
	GetArtifacts(ctx context.Context, certificateID uuid.UUID) (*domain.ManualCertArtifacts, error)
}
