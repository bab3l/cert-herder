package domain

import (
	"time"

	"github.com/google/uuid"
)

// RenewalCandidate is one ACME-managed certificate with its latest certificate expiry and policy fields.
type RenewalCandidate struct {
	TenantID           TenantID
	CertificateID      uuid.UUID
	Status             CertificateStatus
	ACMEProvider       ACMEProviderName
	NotBefore          time.Time
	NotAfter           time.Time
	SunsetAt           *time.Time
	RenewalLeadSeconds *int
	RenewalStartedAt   *time.Time
	NextAttemptAt      *time.Time
}

// ShouldRenewACME returns true if the row is due for renewal at now using defaultLead when RenewalLeadSeconds is nil.
func ShouldRenewACME(r RenewalCandidate, now time.Time, defaultLead time.Duration, staleRenewalBefore time.Time) bool {
	// The first attempt shows the user what is wrong. More cannot succeed until someone changes it.
	if r.Status == StatusFailed && !KnownACMEProvider(r.ACMEProvider) {
		return false
	}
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
func renewalLead(r RenewalCandidate, defaultLead time.Duration) time.Duration {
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

// RenewalRetryDelay is the wait after the given number of consecutive failures: 15m, 30m, 1h
// and so on, up to 24h. notAfter is the current certificate's expiry, or zero if there is none;
// the wait is kept well below the time left, so a short-lived certificate still gets retries.
func RenewalRetryDelay(failures int, now, notAfter time.Time) time.Duration {
	limit := renewalRetryMax
	if !notAfter.IsZero() {
		if left := notAfter.Sub(now); left > 0 {
			limit = min(limit, max(left/4, renewalRetryBase))
		} else {
			limit = time.Hour
		}
	}
	d := renewalRetryBase
	for i := 1; i < failures && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}
