package port

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// ErrNotSupported means that a CA cannot do what was asked.
var ErrNotSupported = errors.New("the CA does not support this")

// RevocationReason says why a certificate is no longer to be trusted.
type RevocationReason = domain.RevocationReason

// Signer is a CA that signs a request at once. An error that only a change by someone can mend is a
// [domain.InvalidError].
type Signer interface {
	Sign(ctx context.Context, r SignRequest) (*SignedCertificate, error)
	// TrustBundle returns the PEM certificates to trust, roots first.
	TrustBundle(ctx context.Context) ([]byte, error)
	// Revoke returns ErrNotSupported if the CA cannot.
	Revoke(ctx context.Context, leafPEM []byte, reason RevocationReason) error
}

// SignRequest says what the certificate must contain. Of the CSR, only the public key is used, after
// checking its signature.
type SignRequest struct {
	CSR           []byte // PEM
	CertificateID uuid.UUID
	Names         []string
	Usage         domain.Usage
	Lifetime      time.Duration // 0 lets the CA decide
}

// SignedCertificate is a CA's answer in PEM. The chain leaves out the root.
type SignedCertificate struct {
	CertificatePEM, ChainPEM []byte
}
