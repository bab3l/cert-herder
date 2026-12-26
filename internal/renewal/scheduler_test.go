package renewal

import (
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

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
	other := &domain.Tenant{Name: "other"}
	if err := st.CreateTenant(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	add := func(id domain.TenantID, provider domain.ACMEProviderName, expiresIn time.Duration) *domain.Certificate {
		req := &domain.Certificate{
			Name: uuid.NewString(), ACMEProvider: provider, ProviderKind: domain.ProviderKindACME, Domains: []string{"x.test"},
			Status: domain.StatusIssued, RenewalEnabled: true,
		}
		if err := st.Tenant(id).CreateCertificate(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if err := st.Tenant(id).InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
			CertificateID: req.ID, NotBefore: now.Add(expiresIn - 90*24*time.Hour), NotAfter: now.Add(expiresIn),
		}); err != nil {
			t.Fatal(err)
		}
		return req
	}
	due, fresh := add(domain.DefaultTenant, domain.ACMELetsEncrypt, 24*time.Hour), add(domain.DefaultTenant, domain.ACMELetsEncrypt, 80*24*time.Hour)
	otherDue := add(other.ID, domain.ACMELetsEncrypt, 24*time.Hour)

	wakes := 0
	s := &Scheduler{Repo: st, Store: st, Jobs: st, Wake: func() { wakes++ }, Policy: Policy{
		DefaultLead: 30 * 24 * time.Hour, StaleAfter: 30 * time.Minute,
	}}
	for range 2 {
		s.tick(t.Context(), slog.Default(), clock.Real{})
	}
	for _, c := range []*domain.Certificate{due, otherDue} {
		list, err := st.Tenant(c.TenantID).ListJobs(t.Context(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].Kind != domain.JobCertRenewDue || list[0].TenantID != c.TenantID || wakes != 2 {
			t.Fatalf("jobs %+v, wakes %d", list, wakes)
		}
	}
	if list, err := st.Tenant(domain.DefaultTenant).ListJobs(t.Context(), fresh.ID); err != nil || len(list) != 0 {
		t.Fatalf("jobs for a fresh certificate: %+v %v", list, err)
	}
}

// A provider that was removed fails once, visibly, and is then left alone until someone changes it.
func TestScheduler_removedProviderIsTriedOnce(t *testing.T) {
	row := domain.RenewalCandidate{
		Status: domain.StatusIssued, ACMEProvider: "buypass", NotBefore: time.Now().Add(-90 * 24 * time.Hour), NotAfter: time.Now(),
	}
	due := func() bool { return domain.ShouldRenewACME(row, time.Now(), time.Hour, time.Now()) }
	if !due() {
		t.Error("never tried, so nobody learns of the problem")
	}
	row.Status = domain.StatusFailed
	if due() {
		t.Error("tried again after it failed")
	}
	row.ACMEProvider = domain.ACMELetsEncrypt
	if !due() {
		t.Error("not tried after the provider was changed")
	}
}
