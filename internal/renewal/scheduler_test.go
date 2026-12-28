package renewal

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

func testStore(t *testing.T) *sqlstore.Store {
	t.Helper()
	db, err := sqlstore.Open("sqlite", "file:"+t.Name()+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	return sqlstore.New(db, "sqlite")
}

func TestScheduler_queuesDueRenewalsOnce(t *testing.T) {
	st := testStore(t)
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

type countingIssuer struct{ orders int }

func (c *countingIssuer) Issue(context.Context, *domain.Certificate) (*port.IssuedCertificate, error) {
	c.orders++
	return nil, errors.New("CA down")
}

func (c *countingIssuer) RenewReplacing(ctx context.Context, cert *domain.Certificate, _ []byte) (*port.IssuedCertificate, error) {
	return c.Issue(ctx, cert)
}

// A certificate that policy no longer permits fails once, visibly, without an order. It is tried again
// when the policy permits it.
func TestScheduler_policyViolationIsTriedOnce(t *testing.T) {
	ctx, all := t.Context(), testStore(t)
	st := all.Tenant(domain.DefaultTenant)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	consumer := &domain.Consumer{Name: "shop", NamePatterns: []string{"a.test"}}
	must(st.CreateConsumer(ctx, consumer))
	cert := &domain.Certificate{
		Name: "x", ACMEProvider: domain.ACMELetsEncrypt, ProviderKind: domain.ProviderKindACME, Domains: []string{"a.test"},
		Status: domain.StatusIssued, RenewalEnabled: true, ConsumerID: &consumer.ID,
	}
	must(st.CreateCertificate(ctx, cert))
	must(st.InsertCertificateVersion(ctx, &domain.CertificateVersion{CertificateID: cert.ID, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now()}))
	setPattern := func(p string) {
		t.Helper()
		consumer.NamePatterns = []string{p}
		must(st.UpdateConsumer(ctx, consumer))
	}

	issuer := &countingIssuer{}
	svc := &acmesvc.Service{Store: all, Issuer: func(context.Context, acmesvc.Order) (port.Issuer, error) { return issuer, nil }, Audit: &audit.Logger{Repo: all}}
	run := svc.JobHandlers(time.Hour)
	s := &Scheduler{Repo: all, Store: all, Jobs: all, Policy: Policy{DefaultLead: time.Hour, StaleAfter: time.Minute}}
	runs := 0
	tick := func() (err error) {
		t.Helper()
		s.tick(ctx, slog.Default(), clock.Real{})
		j, cerr := all.ClaimJob(ctx, port.JobClaim{LockedBy: "w", Now: time.Now(), Until: time.Now().Add(time.Minute)})
		must(cerr)
		if j == nil {
			return nil
		}
		runs++
		err = run[j.Kind](ctx, j)
		j.State = domain.JobFailed
		_, rerr := all.ReleaseJob(ctx, j)
		must(rerr)
		return err
	}

	setPattern("b.test")
	if err := tick(); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("got %v", err)
	}
	for range 3 {
		_ = tick()
	}
	got, err := st.GetCertificate(ctx, cert.ID)
	must(err)
	events, err := all.ListRecent(ctx, domain.DefaultTenant, 10)
	must(err)
	if runs != 1 || issuer.orders != 0 || got.Status != domain.StatusFailed || len(events) != 1 || events[0].Action != domain.AuditRenewalFail {
		t.Fatalf("runs %d, orders %d, status %s, events %+v", runs, issuer.orders, got.Status, events)
	}
	setPattern("a.test")
	_ = tick()
	if issuer.orders != 1 {
		t.Fatal("not tried after the policy was changed")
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

func TestScheduler_deletesOldIdempotencyKeys(t *testing.T) {
	st, now := testStore(t), time.Now()
	tenant := st.Tenant(domain.DefaultTenant)
	credential := &domain.Credential{Name: "k", Role: domain.RoleAdmin, ExpiresAt: now.Add(time.Hour)}
	if _, err := tenant.CreateCredential(t.Context(), credential); err != nil {
		t.Fatal(err)
	}
	claim := func(key string, at time.Time) *domain.RequestClaim {
		t.Helper()
		c, err := tenant.ClaimRequest(t.Context(), domain.IdempotentRequest{CredentialID: credential.ID, Key: key}, at)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	yesterday := now.Add(-domain.RequestKept - time.Minute)
	claim("old", yesterday)
	claim("new", now.Add(-time.Hour))
	(&Scheduler{Repo: st, Store: st, Jobs: st, Policy: Policy{DefaultLead: time.Hour, StaleAfter: time.Hour}}).tick(t.Context(), slog.Default(), clock.Real{})
	// Seen from yesterday, the old one would not have expired.
	if claim("old", yesterday.Add(time.Hour)).Resumed || !claim("new", now).Resumed {
		t.Error("the wrong keys were deleted")
	}
}

// A worker died while it issued. Nothing is due, so only the repair can end the status "renewing".
func TestScheduler_repairsAbandonedWork(t *testing.T) {
	st, now := testStore(t), time.Now()
	tenant := st.Tenant(domain.DefaultTenant)
	const stale = 30 * time.Minute
	add := func(name string, version bool, started time.Duration) uuid.UUID {
		t.Helper()
		c := &domain.Certificate{Name: name, ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMELetsEncrypt, Domains: []string{"x.test"}, Status: domain.StatusDraft}
		err := tenant.CreateCertificate(t.Context(), c)
		if err == nil && version {
			err = tenant.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{CertificateID: c.ID, NotBefore: now, NotAfter: now.Add(90 * 24 * time.Hour)})
		}
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := tenant.ClaimRenewal(t.Context(), c.ID, now.Add(-started), now.Add(-started)); err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		if err := tenant.SetStatus(t.Context(), c.ID, domain.StatusRenewing); err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	want := map[uuid.UUID]domain.CertificateStatus{
		add("renewal", true, time.Hour): domain.StatusIssued, add("first", false, time.Hour): domain.StatusFailed,
		add("still at work", true, stale/2): domain.StatusRenewing,
	}
	(&Scheduler{Repo: st, Store: st, Jobs: st, Policy: Policy{DefaultLead: time.Hour, StaleAfter: stale}}).tick(t.Context(), slog.Default(), clock.Real{})
	for id, status := range want {
		c, err := tenant.GetCertificate(t.Context(), id)
		if err != nil || c.Status != status || (c.RenewalStartedAt != nil) != (status == domain.StatusRenewing) {
			t.Errorf("%s: status %s, want %s, lock %v, %v", c.Name, c.Status, status, c.RenewalStartedAt, err)
		}
	}
}
