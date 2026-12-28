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

// CAError means that a CA could not be asked, or failed. The same request may work later.
type CAError struct {
	// Unavailable is false if somebody most likely has to do something first.
	Unavailable bool
	// Text is for everyone who may use the CA, so it has no details, unlike Err.
	Text string
	Err  error
}

func (e CAError) Error() string { return e.Err.Error() }

func (e CAError) Unwrap() error { return e.Err }

// RevocationReason says why a certificate is no longer to be trusted.
type RevocationReason = domain.RevocationReason

// Signer is a CA that signs a request at once. An error that only a change by someone can mend is a
// [domain.InvalidError], and one that is the fault of the CA's server a [CAError].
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
