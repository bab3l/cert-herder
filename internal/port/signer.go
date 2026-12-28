package port

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// RevocationReason is why a certificate is revoked.
type RevocationReason int

// Signer is a CA that signs a request at once.
type Signer interface {
	Sign(ctx context.Context, r SignRequest) (*SignedCertificate, error)
	// TrustBundle returns the PEM certificates to trust, roots first.
	TrustBundle(ctx context.Context) ([]byte, error)
	// Revoke is ErrNotSupported if the CA cannot.
	Revoke(ctx context.Context, leafPEM []byte, reason RevocationReason) error
}

// SignRequest says what the certificate must contain. Of the CSR, only the public key is used, after checking
// its signature.
type SignRequest struct {
	CSR           []byte // PEM
	CertificateID uuid.UUID
	Names         []string
	Usage         domain.Usage
	Lifetime      time.Duration // 0: the CA decides
}

// SignedCertificate is what a [Signer] returns.
type SignedCertificate struct {
	CertificatePEM, ChainPEM []byte
}
