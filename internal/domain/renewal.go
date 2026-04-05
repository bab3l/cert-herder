package domain

import (
	"time"

	"github.com/google/uuid"
)

// ACMERenewalScanRow is one ACME-managed request with its latest certificate expiry and policy fields.
type ACMERenewalScanRow struct {
	RequestID          uuid.UUID
	NotAfter           time.Time
	SunsetAt           *time.Time
	RenewalLeadSeconds *int
	RenewalStartedAt   *time.Time
}

// ShouldRenewACME returns true if the row is due for renewal at now using defaultLead when RenewalLeadSeconds is nil.
func ShouldRenewACME(r ACMERenewalScanRow, now time.Time, defaultLead time.Duration, staleRenewalBefore time.Time) bool {
	if r.SunsetAt != nil && !now.Before(*r.SunsetAt) {
		return false
	}
	lead := defaultLead
	if r.RenewalLeadSeconds != nil && *r.RenewalLeadSeconds > 0 {
		lead = time.Duration(*r.RenewalLeadSeconds) * time.Second
	}
	threshold := now.Add(lead)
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
