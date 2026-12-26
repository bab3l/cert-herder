package renewal

import (
	"log/slog"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/domain"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func TestScheduler_queuesDueRenewalsOnce(t *testing.T) {
	db, err := sqlstore.Open("sqlite", "file:TestScheduler?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st := sqlstore.New(db, "sqlite")
	now := time.Now().UTC()
	add := func(expiresIn time.Duration) *domain.CertRequest {
		req := &domain.CertRequest{
			Name: "x", ProviderKind: domain.ProviderKindACME, Domains: []string{"x.test"},
			Status: domain.StatusIssued, RenewalEnabled: true,
		}
		if err := st.CreateCertRequest(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if err := st.InsertCertificateIssuance(t.Context(), &domain.CertificateIssuance{
			RequestID: req.ID, NotBefore: now.Add(expiresIn - 90*24*time.Hour), NotAfter: now.Add(expiresIn),
		}); err != nil {
			t.Fatal(err)
		}
		return req
	}
	due, fresh := add(24*time.Hour), add(80*24*time.Hour)

	wakes := 0
	s := &Scheduler{Repo: st, Jobs: st, Wake: func() { wakes++ }, Policy: Policy{
		DefaultLead: 30 * 24 * time.Hour, StaleAfter: 30 * time.Minute,
	}}
	for range 2 {
		s.tick(t.Context(), slog.Default(), clock.Real{})
	}
	list, err := st.ListJobs(t.Context(), due.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Kind != domain.JobCertRenewDue || wakes != 1 {
		t.Fatalf("jobs %+v, wakes %d", list, wakes)
	}
	if list, err = st.ListJobs(t.Context(), fresh.ID); err != nil || len(list) != 0 {
		t.Fatalf("jobs for a fresh certificate: %+v %v", list, err)
	}
}
