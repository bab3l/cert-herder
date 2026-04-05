package renewal

import (
	"time"

	"github.com/cert-herder/cert-herder/internal/config"
)

// Policy is the shared renewal window rule used by the scheduler and metrics.
type Policy struct {
	DefaultLead time.Duration
	StaleAfter  time.Duration
}

// NewPolicy builds policy from global default lead and ACME runtime config.
func NewPolicy(acme config.ACMEConfig) Policy {
	return Policy{
		DefaultLead: config.RenewalLead(),
		StaleAfter:  acme.RenewalStaleAfter,
	}
}

// StaleBefore returns the cutoff for treating an in-flight renewal as stale (same as scheduler).
func (p Policy) StaleBefore(now time.Time) time.Time {
	return now.Add(-p.StaleAfter)
}
