package acmesvc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// hookIssuer runs hook during issuance, then behaves like fakeIssuer.
type hookIssuer struct {
	fakeIssuer
	hook func(ctx context.Context)
}

func (h *hookIssuer) Issue(ctx context.Context, req *domain.Certificate) (*port.IssuedCertificate, error) {
	h.hook(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return h.fakeIssuer.Issue(ctx, req)
}

func (h *hookIssuer) RenewReplacing(ctx context.Context, req *domain.Certificate, _ []byte) (*port.IssuedCertificate, error) {
	return h.Issue(ctx, req)
}

func lockingFixture(t *testing.T, now time.Time) (testStore, uuid.UUID, *port.IssuedCertificate) {
	t.Helper()
	st, cleanup := testSQLiteStore(t)
	t.Cleanup(cleanup)
	id := uuid.New()
	if err := st.CreateCertificate(t.Context(), acmeTestRequest(id)); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := testECCertPEM(t, now)
	return st, id, &port.IssuedCertificate{CertificatePEM: certPEM, PrivateKeyPEM: keyPEM}
}

func TestService_callerCancelledMidIssue_stillCompletes(t *testing.T) {
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	st, id, issued := lockingFixture(t, now)
	ctx, cancel := context.WithCancel(t.Context())
	s := &Service{
		Store:  st,
		Issuer: perTenant(&hookIssuer{fakeIssuer: fakeIssuer{issued: issued}, hook: func(context.Context) { cancel() }}),
		Audit:  &audit.Logger{Repo: st},
		Clock:  fixedClock{t: now},
	}
	if err := s.IssueACME(ctx, domain.DefaultTenant, id); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCertificate(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.StatusIssued || got.RenewalStartedAt != nil {
		t.Fatalf("status %q lock %v", got.Status, got.RenewalStartedAt)
	}
}

func TestService_concurrentIssue_isRejected(t *testing.T) {
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	st, id, issued := lockingFixture(t, now)
	s := &Service{Store: st, Clock: fixedClock{t: now}}
	var inner error
	s.Issuer = perTenant(&hookIssuer{
		fakeIssuer: fakeIssuer{issued: issued},
		hook:       func(ctx context.Context) { inner = s.RenewACME(ctx, domain.DefaultTenant, id) },
	})
	if err := s.IssueACME(t.Context(), domain.DefaultTenant, id); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(inner, ErrInProgress) {
		t.Fatalf("inner error %v", inner)
	}
}

func TestService_staleLock_isTakenOver(t *testing.T) {
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	st, id, issued := lockingFixture(t, now)
	abandoned := now.Add(-time.Hour)
	ok, err := st.ClaimRenewal(t.Context(), id, abandoned, abandoned.Add(-time.Minute))
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	s := &Service{Store: st, Issuer: perTenant(&fakeIssuer{issued: issued}), Clock: fixedClock{t: now}}
	if err := s.RenewACME(t.Context(), domain.DefaultTenant, id); err != nil {
		t.Fatal(err)
	}
}

func TestService_failuresBackOffAndReset(t *testing.T) {
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	st, id, issued := lockingFixture(t, now)
	iss := &fakeIssuer{err: errors.New("acme down")}
	s := &Service{Store: st, Issuer: perTenant(iss), Clock: fixedClock{t: now}}
	for i, wait := range []time.Duration{15 * time.Minute, 30 * time.Minute} {
		if err := s.RenewACME(t.Context(), domain.DefaultTenant, id); err == nil {
			t.Fatal("expected failure")
		}
		got, err := st.GetCertificate(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if got.RenewalFailures != i+1 || got.RenewalNextAttemptAt == nil || !got.RenewalNextAttemptAt.Equal(now.Add(wait)) {
			t.Fatalf("attempt %d: failures %d next %v", i+1, got.RenewalFailures, got.RenewalNextAttemptAt)
		}
	}
	iss.err, iss.issued = nil, issued
	if err := s.RenewACME(t.Context(), domain.DefaultTenant, id); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCertificate(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got.RenewalFailures != 0 || got.RenewalNextAttemptAt != nil {
		t.Fatalf("not reset: %d %v", got.RenewalFailures, got.RenewalNextAttemptAt)
	}
}

// A second scheduler may act on a list it read before the first one finished.
func TestService_RenewACMEIfDue_outdatedList(t *testing.T) {
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	const lead = 30 * 24 * time.Hour
	for name, issueErr := range map[string]error{"renewed": nil, "failed": errors.New("acme down")} {
		t.Run(name, func(t *testing.T) {
			st, id, issued := lockingFixture(t, now)
			if err := st.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
				CertificateID: id, NotBefore: now.Add(-89 * 24 * time.Hour), NotAfter: now.Add(24 * time.Hour), CreatedAt: now.Add(-89 * 24 * time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			orders := 0
			s := &Service{Store: st, Clock: fixedClock{t: now}, Issuer: perTenant(&hookIssuer{
				fakeIssuer: fakeIssuer{issued: issued, err: issueErr},
				hook:       func(context.Context) { orders++ },
			})}
			if err := s.RenewACMEIfDue(t.Context(), domain.DefaultTenant, id, lead); !errors.Is(err, issueErr) {
				t.Fatal(err)
			}
			before, err := st.GetCertificate(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.RenewACMEIfDue(t.Context(), domain.DefaultTenant, id, lead); err != nil {
				t.Fatal(err)
			}
			after, err := st.GetCertificate(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if orders != 1 || after.RenewalFailures != before.RenewalFailures || after.RenewalStartedAt != nil {
				t.Fatalf("orders %d, failures %d -> %d, lock %v", orders, before.RenewalFailures, after.RenewalFailures, after.RenewalStartedAt)
			}
		})
	}
}

func TestService_editDuringIssuance_isKept(t *testing.T) {
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	st, id, issued := lockingFixture(t, now)
	s := &Service{Store: st, Clock: fixedClock{t: now}, Issuer: perTenant(&hookIssuer{
		fakeIssuer: fakeIssuer{issued: issued},
		hook: func(ctx context.Context) {
			req, err := st.GetCertificate(ctx, id)
			if err != nil {
				t.Error(err)
				return
			}
			req.RenewalEnabled = false
			if err := st.UpdateCertificate(ctx, req); err != nil {
				t.Error(err)
			}
		},
	})}
	if err := s.IssueACME(t.Context(), domain.DefaultTenant, id); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCertificate(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got.RenewalEnabled || got.Status != domain.StatusIssued {
		t.Fatalf("renewal_enabled %v status %q", got.RenewalEnabled, got.Status)
	}
}
