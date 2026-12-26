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
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// hookIssuer runs hook during issuance, then behaves like fakeIssuer.
type hookIssuer struct {
	fakeIssuer
	hook func(ctx context.Context)
}

func (h *hookIssuer) Issue(ctx context.Context, req *domain.CertRequest) (*port.IssuedCertificate, error) {
	h.hook(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return h.fakeIssuer.Issue(ctx, req)
}

func (h *hookIssuer) Renew(ctx context.Context, req *domain.CertRequest) (*port.IssuedCertificate, error) {
	return h.Issue(ctx, req)
}

func lockingFixture(t *testing.T, now time.Time) (*sqlstore.Store, uuid.UUID, *port.IssuedCertificate) {
	t.Helper()
	st, cleanup := testSQLiteStore(t)
	t.Cleanup(cleanup)
	id := uuid.New()
	if err := st.CreateCertRequest(t.Context(), acmeTestRequest(id)); err != nil {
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
		Repo:   st,
		Issuer: &hookIssuer{fakeIssuer: fakeIssuer{issued: issued}, hook: func(context.Context) { cancel() }},
		Audit:  &audit.Logger{Repo: st},
		Clock:  fixedClock{t: now},
	}
	if err := s.IssueACME(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCertRequest(t.Context(), id)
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
	s := &Service{Repo: st, Clock: fixedClock{t: now}}
	var inner error
	s.Issuer = &hookIssuer{
		fakeIssuer: fakeIssuer{issued: issued},
		hook:       func(ctx context.Context) { inner = s.RenewACME(ctx, id) },
	}
	if err := s.IssueACME(t.Context(), id); err != nil {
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
	s := &Service{Repo: st, Issuer: &fakeIssuer{issued: issued}, Clock: fixedClock{t: now}}
	if err := s.RenewACME(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func TestService_failuresBackOffAndReset(t *testing.T) {
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	st, id, issued := lockingFixture(t, now)
	iss := &fakeIssuer{err: errors.New("acme down")}
	s := &Service{Repo: st, Issuer: iss, Clock: fixedClock{t: now}}
	for i, wait := range []time.Duration{15 * time.Minute, 30 * time.Minute} {
		if err := s.RenewACME(t.Context(), id); err == nil {
			t.Fatal("expected failure")
		}
		got, err := st.GetCertRequest(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if got.RenewalFailures != i+1 || got.RenewalNextAttemptAt == nil || !got.RenewalNextAttemptAt.Equal(now.Add(wait)) {
			t.Fatalf("attempt %d: failures %d next %v", i+1, got.RenewalFailures, got.RenewalNextAttemptAt)
		}
	}
	iss.err, iss.issued = nil, issued
	if err := s.RenewACME(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCertRequest(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got.RenewalFailures != 0 || got.RenewalNextAttemptAt != nil {
		t.Fatalf("not reset: %d %v", got.RenewalFailures, got.RenewalNextAttemptAt)
	}
}
