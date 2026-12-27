package port

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// ErrStored means that the tenant already has this certificate, as a version of some other one.
var ErrStored = errors.New("this certificate is already stored")

// ImportRepository persists certificates that were not issued here.
type ImportRepository interface {
	// ImportCertificate creates a certificate together with its first version. It returns [ErrStored]
	// if the tenant has a version with the same fingerprint.
	ImportCertificate(ctx context.Context, c *domain.Certificate, v *domain.CertificateVersion) error
	// AddVersion stores v as the newest version of c, together with c's status and KeyExposed. It
	// returns [ErrChanged] if c was changed since it was read, or if its newest version no longer has
	// the sequence number latest, which is 0 if there was none.
	AddVersion(ctx context.Context, c *domain.Certificate, v *domain.CertificateVersion, latest int64) error
	// FindVersions returns the versions with this fingerprint, oldest first.
	FindVersions(ctx context.Context, fingerprint string) ([]domain.CertificateVersion, error)
}

// CSRStore keeps the last CSR made for each manual certificate.
type CSRStore interface {
	SaveCSR(ctx context.Context, certificateID uuid.UUID, csrPEM, keyPEM []byte) error
	// GetCSRKey returns nil without an error if there is no CSR.
	GetCSRKey(ctx context.Context, certificateID uuid.UUID) (csrPEM, keyPEM []byte, err error)
}
