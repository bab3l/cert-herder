package port

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// ErrRejected marks a failure that retrying cannot fix, such as a denied permission or a wrong
// path. Wrap it with %w. Callers retry every other error.
var ErrRejected = errors.New("rejected")

// DeliveryRequest is one certificate version to place at one destination.
type DeliveryRequest struct {
	// Path is where to put it, already expanded from the destination's template.
	Path          string
	CertificateID uuid.UUID
	VersionID     uuid.UUID
	// Sequence orders the versions of one certificate: 1 for the first, higher for later ones.
	Sequence int64
	Names    []string
	NotAfter time.Time
	// Fingerprint is the lower-case hex SHA-256 of the leaf certificate's DER bytes.
	Fingerprint string
	Certificate StoredCertificate
}

// DeliveryState is what a destination holds at a path.
type DeliveryState struct {
	// Fingerprint has the form used in DeliveryRequest, or is empty if nothing is there.
	Fingerprint string
	// Revision is the destination's own version of the entry, such as a Vault KV version.
	Revision string
	// Written is set by Deliver if it changed what is there.
	Written bool
}

// VersionStored tells whoever delivers that a certificate has a new current version, or new
// destinations. It returns quickly. It is only a hint: what was missed is found later, so callers log an
// error rather than fail.
type VersionStored func(ctx context.Context, tenant domain.TenantID, certificateID uuid.UUID) error

// Destination receives certificates. Both methods are safe to repeat and for concurrent use, stop
// when ctx ends, and never put key material or credentials in errors.
type Destination interface {
	Deliver(ctx context.Context, req DeliveryRequest) (DeliveryState, error)
	// Inspect reports what is at path, so that changes made by others can be detected.
	Inspect(ctx context.Context, path string) (DeliveryState, error)
}
