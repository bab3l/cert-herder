package domain

import (
	"time"

	"github.com/google/uuid"
)

// ACMERenewalScanRow is one ACME-managed request with its latest certificate expiry and policy fields.
type ACMERenewalScanRow struct {
	RequestID          uuid.UUID
	NotBefore          time.Time
	NotAfter           time.Time
	SunsetAt           *time.Time
	RenewalLeadSeconds *int
	RenewalStartedAt   *time.Time
	NextAttemptAt      *time.Time
}

// ShouldRenewACME returns true if the row is due for renewal at now using defaultLead when RenewalLeadSeconds is nil.
func ShouldRenewACME(r ACMERenewalScanRow, now time.Time, defaultLead time.Duration, staleRenewalBefore time.Time) bool {
	if r.SunsetAt != nil && !now.Before(*r.SunsetAt) {
		return false
	}
	if r.NextAttemptAt != nil && now.Before(*r.NextAttemptAt) {
		return false
	}
	threshold := now.Add(renewalLead(r, defaultLead))
	if r.NotAfter.After(threshold) {
		return false
	}
	if r.RenewalStartedAt != nil && !r.RenewalStartedAt.IsZero() {
		if !r.RenewalStartedAt.Before(staleRenewalBefore) {
			return false
		}
	}
	return true
}

// renewalLead returns how long before expiry to renew. The lead never covers the whole
// lifetime, because a new certificate would then be due again immediately.
func renewalLead(r ACMERenewalScanRow, defaultLead time.Duration) time.Duration {
	lifetime := r.NotAfter.Sub(r.NotBefore)
	if r.RenewalLeadSeconds != nil && *r.RenewalLeadSeconds > 0 {
		lead := time.Duration(*r.RenewalLeadSeconds) * time.Second
		if lead < lifetime {
			return lead
		}
		return lifetime / 3
	}
	return min(defaultLead, lifetime/3)
}

const (
	renewalRetryBase = 15 * time.Minute
	renewalRetryMax  = 24 * time.Hour
)

// RenewalRetryDelay is the wait after the given number of consecutive failures:
// 15m, 30m, 1h and so on, up to 24h.
func RenewalRetryDelay(failures int) time.Duration {
	d := renewalRetryBase
	for i := 1; i < failures && d < renewalRetryMax; i++ {
		d *= 2
	}
	return min(d, renewalRetryMax)
}
