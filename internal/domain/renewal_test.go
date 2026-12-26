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
		r := RenewalCandidate{
			CertificateID: rid,
			NotAfter:      na,
		}
		if !ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected due")
		}
	})

	t.Run("not_due", func(t *testing.T) {
		na := now.Add(60 * 24 * time.Hour)
		r := RenewalCandidate{CertificateID: rid, NotAfter: na}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected not due")
		}
	})

	t.Run("sunset_past", func(t *testing.T) {
		sun := now.Add(-time.Hour)
		r := RenewalCandidate{CertificateID: rid, NotAfter: now, SunsetAt: &sun}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected blocked by sunset")
		}
	})

	t.Run("renewal_in_flight", func(t *testing.T) {
		started := now.Add(-5 * time.Minute)
		r := RenewalCandidate{
			CertificateID:    rid,
			NotAfter:         now,
			RenewalStartedAt: &started,
		}
		if ShouldRenewACME(r, now, lead, stale) {
			t.Fatal("expected skip while renewing")
		}
	})
}

func TestShouldRenewACME_lifetimeAndBackoff(t *testing.T) {
	issued := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	tooLong := int((60 * day).Seconds())
	later := issued.Add(17 * time.Hour)
	for name, tc := range map[string]struct {
		life, age time.Duration
		lead      *int
		next      *time.Time
		want      bool
	}{
		"24h fresh":               {life: day, age: 0},
		"24h at two thirds":       {life: day, age: 16 * time.Hour, want: true},
		"24h waiting for backoff": {life: day, age: 16 * time.Hour, next: &later},
		"24h backoff over":        {life: day, age: 17 * time.Hour, next: &later, want: true},
		"45d fresh":               {life: 45 * day, age: 0},
		"45d at 31 days":          {life: 45 * day, age: 31 * day, want: true},
		"90d at 59 days":          {life: 90 * day, age: 59 * day},
		"90d at 60 days":          {life: 90 * day, age: 60 * day, want: true},
		"override over lifetime":  {life: 45 * day, age: 0, lead: &tooLong},
	} {
		t.Run(name, func(t *testing.T) {
			now := issued.Add(tc.age)
			r := RenewalCandidate{NotBefore: issued, NotAfter: issued.Add(tc.life), RenewalLeadSeconds: tc.lead, NextAttemptAt: tc.next}
			if got := ShouldRenewACME(r, now, 30*day, now.Add(-30*time.Minute)); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestRenewalRetryDelay(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		failures int
		left     time.Duration // zero means no certificate yet
		want     time.Duration
	}{
		{1, 0, 15 * time.Minute},
		{2, 0, 30 * time.Minute},
		{7, 0, 16 * time.Hour},
		{1000, 0, 24 * time.Hour},
		{1000, 30 * 24 * time.Hour, 24 * time.Hour},
		{1000, 8 * time.Hour, 2 * time.Hour},
		{1000, time.Minute, 15 * time.Minute},
		{1000, -time.Hour, time.Hour},
	} {
		var notAfter time.Time
		if tc.left != 0 {
			notAfter = now.Add(tc.left)
		}
		if got := RenewalRetryDelay(tc.failures, now, notAfter); got != tc.want {
			t.Errorf("%d failures, %v left: got %v want %v", tc.failures, tc.left, got, tc.want)
		}
	}
}
