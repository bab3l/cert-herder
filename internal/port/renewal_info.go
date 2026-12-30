package port

import (
	"context"
	"time"
)

// RenewalWindow is when a CA suggests replacing a certificate (ACME Renewal Information, RFC 9773).
type RenewalWindow struct {
	Start, End time.Time
	// CheckAgainAt is when to ask the CA again.
	CheckAgainAt time.Time
}

// Directory is the address of an ACME CA.
type Directory struct {
	URL string
	// Custom means that no administrator has chosen it, so it may not be anywhere. It is a certificate's custom_acme_url.
	Custom bool
}

// RenewalAdvisor asks a CA when to renew. It returns nil if the CA offers no advice.
type RenewalAdvisor interface {
	RenewalWindow(ctx context.Context, directory Directory, leafPEM, chainPEM []byte) (*RenewalWindow, error)
}
