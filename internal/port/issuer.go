package port

import (
	"context"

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
