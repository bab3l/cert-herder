package sqlstore

import (
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestStore_renewalLock(t *testing.T) {
	db, err := Open(dialectSQLite, "file:TestStore_renewalLock?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(t.Context(), db, dialectSQLite); err != nil {
		t.Fatal(err)
	}
	checkRenewalLock(t, New(db, dialectSQLite))
}

// checkRenewalLock runs against every supported database.
func checkRenewalLock(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	now := time.Date(2026, 4, 5, 12, 0, 0, 123456789, time.UTC)
	stale := now.Add(-30 * time.Minute)
	req := &domain.CertRequest{
		Name: "lock", ProviderKind: domain.ProviderKindACME, Domains: []string{"lock.test"},
		Status: domain.StatusRenewing, RenewalEnabled: true,
	}
	if err := s.CreateCertRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertCertificateIssuance(ctx, &domain.CertificateIssuance{
		RequestID: req.ID, NotBefore: now, NotAfter: now.Add(time.Hour), ProviderKind: domain.ProviderKindACME,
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
	if err := s.UpdateCertRequest(ctx, req); err != nil {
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
	rows, err := s.ListACMERenewalScanRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range rows {
		if r.RequestID == req.ID {
			found = true
			if r.RenewalStartedAt != nil || r.NextAttemptAt == nil || !r.NextAttemptAt.Equal(next) || !r.NotBefore.Equal(now) {
				t.Fatalf("scan row %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("a request left in renewing must stay visible to the scheduler")
	}
	claim(now.Add(time.Second), true)
}
