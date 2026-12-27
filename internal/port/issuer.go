package port

import (
	"context"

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
