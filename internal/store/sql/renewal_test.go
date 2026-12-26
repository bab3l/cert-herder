package sqlstore

import (
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestStore_renewalLock(t *testing.T) {
	checkRenewalLock(t, openTestDB(t))
}

// checkRenewalLock runs against every supported database.
func checkRenewalLock(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	now := time.Date(2026, 4, 5, 12, 0, 0, 123456789, time.UTC)
	stale := now.Add(-30 * time.Minute)
	req := &domain.Certificate{
		Name: "lock", ProviderKind: domain.ProviderKindACME, Domains: []string{"lock.test"},
		Status: domain.StatusRenewing, RenewalEnabled: true,
	}
	if err := s.CreateCertificate(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertCertificateVersion(ctx, &domain.CertificateVersion{
		CertificateID: req.ID, NotBefore: now, NotAfter: now.Add(time.Hour), ProviderKind: domain.ProviderKindACME,
	}); err != nil {
		t.Fatal(err)
	}
	claim := func(at time.Time, want bool) {
		t.Helper()
		got, err := s.ClaimRenewal(ctx, req.ID, at, stale)
		if err != nil || got != want {
			t.Fatalf("claim got %v want %v err %v", got, want, err)
		}
	}
	claim(now, true)
	claim(now.Add(time.Second), false)

	// Ordinary updates must not drop the lock.
	if err := s.UpdateCertificate(ctx, req); err != nil {
		t.Fatal(err)
	}
	claim(now.Add(time.Second), false)

	// A worker that lost its lock must not release the current one.
	if err := s.FinishRenewal(ctx, req.ID, now.Add(-time.Hour), 0, nil); err != nil {
		t.Fatal(err)
	}
	claim(now.Add(time.Second), false)

	next := now.Add(time.Hour)
	if err := s.FinishRenewal(ctx, req.ID, now, 3, &next); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListRenewalCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range rows {
		if r.CertificateID == req.ID {
			found = true
			if r.RenewalStartedAt != nil || r.NextAttemptAt == nil || !r.NextAttemptAt.Equal(next) || !r.NotBefore.Equal(now) {
				t.Fatalf("scan row %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("a certificate left in renewing must stay visible to the scheduler")
	}
	claim(now.Add(time.Second), true)
}
