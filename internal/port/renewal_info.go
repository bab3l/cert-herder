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

// RenewalAdvisor asks a CA when to renew. It returns nil if the CA offers no advice.
type RenewalAdvisor interface {
	RenewalWindow(ctx context.Context, directoryURL string, leafPEM, chainPEM []byte) (*RenewalWindow, error)
}
