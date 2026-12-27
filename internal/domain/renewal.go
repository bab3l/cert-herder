package domain

import (
	"time"

	"github.com/google/uuid"
)

// RenewalCandidate is one ACME-managed certificate with its latest version and policy fields.
type RenewalCandidate struct {
	TenantID      TenantID
	CertificateID uuid.UUID
	Status        CertificateStatus
	// IssuerID, ACMEProvider and CustomACMEURL say where the certificate is ordered from now.
	IssuerID           *uuid.UUID
	ACMEProvider       ACMEProviderName
	CustomACMEURL      string
	SunsetAt           *time.Time
	RenewalLeadSeconds *int
	ProfileLeadSeconds *int // used if RenewalLeadSeconds is nil
	RenewalStartedAt   *time.Time
	NextAttemptAt      *time.Time

	VersionID uuid.UUID
	NotBefore time.Time
	NotAfter  time.Time
	// RenewAfter and RenewCheckAt are those of [CertificateVersion].
	RenewAfter   *time.Time
	RenewCheckAt *time.Time
	// VersionProvider and VersionURL say where the version was ordered from. VersionProvider is empty for
	// one that was imported.
	VersionProvider ACMEProviderName
	VersionURL      string
}

// ShouldRenewACME returns true if the certificate is due for renewal at now. defaultLead applies when
// neither the certificate nor its profile sets a lead.
func ShouldRenewACME(r RenewalCandidate, now time.Time, defaultLead time.Duration, staleRenewalBefore time.Time) bool {
	// The first attempt shows the user what is wrong. More cannot succeed until someone changes it.
	if r.Status == StatusFailed && r.IssuerID == nil && !KnownACMEProvider(r.ACMEProvider) {
		return false
	}
	if r.SunsetAt != nil && !now.Before(*r.SunsetAt) {
		return false
	}
	if r.NextAttemptAt != nil && now.Before(*r.NextAttemptAt) {
		return false
	}
	if now.Before(renewalTime(r, defaultLead)) {
		return false
	}
	if r.RenewalStartedAt != nil && !r.RenewalStartedAt.IsZero() {
		if !r.RenewalStartedAt.Before(staleRenewalBefore) {
			return false
		}
	}
	return true
}

// renewalTime returns when to renew: at the moment the CA advises, or else a lead before expiry.
//
// A lead that someone has set is kept even if the CA advises a later moment. Without one, the CA's advice
// may be later than the default, but not so late that less than half the default lead is left for retries.
// Advice to renew at once is not followed for a version less than a day old (or a third of its lifetime):
// a CA that always says so would otherwise cause an endless series of orders.
func renewalTime(r RenewalCandidate, defaultLead time.Duration) time.Time {
	lifetime := r.NotAfter.Sub(r.NotBefore)
	lead, set := renewalLead(r, defaultLead)
	byLifetime := r.NotAfter.Add(-lead)
	if r.RenewAfter == nil {
		return byLifetime
	}
	latest := byLifetime
	if !set {
		latest = r.NotAfter.Add(-lead / 2)
	}
	at := *r.RenewAfter
	if earliest := r.NotBefore.Add(min(24*time.Hour, lifetime/3)); at.Before(earliest) {
		at = earliest
	}
	if at.After(latest) {
		return latest
	}
	return at
}

// renewalLead returns how long before expiry to renew, and whether someone has set it. The lead never
// covers the whole lifetime, because a new certificate would then be due again immediately.
func renewalLead(r RenewalCandidate, defaultLead time.Duration) (lead time.Duration, set bool) {
	lifetime := r.NotAfter.Sub(r.NotBefore)
	seconds := r.RenewalLeadSeconds
	if seconds == nil {
		seconds = r.ProfileLeadSeconds
	}
	if seconds != nil && *seconds > 0 {
		if lead := time.Duration(*seconds) * time.Second; lead < lifetime {
			return lead, true
		}
		return lifetime / 3, true
	}
	return min(defaultLead, lifetime/3), false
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
