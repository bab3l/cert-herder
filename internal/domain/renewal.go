package domain

import (
	"time"

	"github.com/google/uuid"
)

// RenewalCandidate is one certificate that is obtained automatically, with its latest version and policy fields.
type RenewalCandidate struct {
	TenantID      TenantID
	CertificateID uuid.UUID
	Status        CertificateStatus
	ProviderKind  ProviderKind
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
	// VersionKind is manual for a version that was imported or uploaded. VersionProvider and VersionURL say
	// which ACME CA a version was ordered from, and are empty for others.
	VersionKind     ProviderKind
	VersionProvider ACMEProviderName
	// VersionKeyless is only set in a [CertificateOverview]. See [CertificateVersion.NeedsCSR].
	VersionKeyless   bool
	VersionURL       string
	VersionCreatedAt time.Time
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
	if now.Before(renewalTime(r, now, defaultLead)) {
		return false
	}
	if r.RenewalStartedAt != nil && !r.RenewalStartedAt.IsZero() {
		if !r.RenewalStartedAt.Before(staleRenewalBefore) {
			return false
		}
	}
	return true
}

// RenewalReason says what decides when a certificate is renewed.
type RenewalReason string

const (
	RenewalByCA       RenewalReason = "ca"        // the CA's advice
	RenewalByLead     RenewalReason = "lead"      // the lead set on the certificate or its profile
	RenewalByLifetime RenewalReason = "lifetime"  // the default lead or a part of the lifetime
	RenewalByAge      RenewalReason = "age"       // the least age of a version
	RenewalByCALate   RenewalReason = "ca_capped" // the CA's advice was too close to expiry
)

func renewalTime(r RenewalCandidate, now time.Time, defaultLead time.Duration) time.Time {
	at, _ := RenewalTime(r, now, defaultLead)
	return at
}

// RenewalTime returns when to renew, and why: at the moment the CA advises, or else a lead before expiry.
//
// A lead that someone has set is kept even if the CA advises a later moment. Without one, the CA's advice
// may be later than the default, but not so late that less than half the default lead is left for retries.
func RenewalTime(r RenewalCandidate, now time.Time, defaultLead time.Duration) (time.Time, RenewalReason) {
	lead, set := renewalLead(r, defaultLead)
	at, why := r.NotAfter.Add(-lead), RenewalByLifetime
	if set {
		why = RenewalByLead
	}
	if r.RenewAfter != nil {
		latest, capped := at, why
		if !set {
			latest, capped = r.NotAfter.Add(-lead/2), RenewalByCALate
		}
		at, why = *r.RenewAfter, RenewalByCA
		if at.After(latest) {
			at, why = latest, capped
		}
	}
	if earliest := minimumAge(r, now); at.Before(earliest) {
		return earliest, RenewalByAge
	}
	return at, why
}

const minRenewalAge = 15 * time.Minute

// minimumAge returns the earliest time to renew a version that we ordered: a day after that, or after a
// third of the time it had left. Without this, a new version that is due at once would be replaced by
// another one like it, without end. That happens with a long lead, a backdated certificate, a wrong clock or
// a CA that always advises to renew.
func minimumAge(r RenewalCandidate, now time.Time) time.Time {
	// A version from the future was stored while the clock was wrong, so its age says nothing.
	if (r.VersionProvider == "" && r.VersionKind != ProviderKindInternal) || r.VersionCreatedAt.After(now.Add(minRenewalAge)) {
		return time.Time{}
	}
	age := max(minRenewalAge, min(24*time.Hour, r.NotAfter.Sub(r.VersionCreatedAt)/3))
	// A CA may give less time than was asked for. The certificate must not expire while we wait.
	if lifetime := r.NotAfter.Sub(r.NotBefore); lifetime > 0 {
		age = min(age, max(lifetime/2, time.Minute))
	}
	return r.VersionCreatedAt.Add(age)
}

// renewalLead returns how long before expiry to renew, and whether someone has set it. The lead never
// covers the whole lifetime, because a new certificate would then be due immediately.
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
