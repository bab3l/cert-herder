package domain

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestShouldRenewACME(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	lead := 30 * 24 * time.Hour
	stale := now.Add(-30 * time.Minute)
	rid := uuid.MustParse("00000000-0000-0000-0000-000000000001")

	t.Run("due", func(t *testing.T) {
		na := now.Add(20 * 24 * time.Hour) // expires in 20d < 30d lead
		r := ACMERenewalScanRow{
			RequestID: rid,
			NotAfter:  na,
		}
		if !ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected due")
		}
	})

	t.Run("not_due", func(t *testing.T) {
		na := now.Add(60 * 24 * time.Hour)
		r := ACMERenewalScanRow{RequestID: rid, NotAfter: na}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected not due")
		}
	})

	t.Run("sunset_past", func(t *testing.T) {
		sun := now.Add(-time.Hour)
		r := ACMERenewalScanRow{RequestID: rid, NotAfter: now, SunsetAt: &sun}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected blocked by sunset")
		}
	})

	t.Run("renewal_in_flight", func(t *testing.T) {
		started := now.Add(-5 * time.Minute)
		r := ACMERenewalScanRow{
			RequestID:        rid,
			NotAfter:         now,
			RenewalStartedAt: &started,
		}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected skip while renewing")
		}
	})
}
