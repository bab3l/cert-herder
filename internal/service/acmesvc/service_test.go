package acmesvc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

type fakeIssuer struct {
	issued *port.IssuedCertificate
	err    error
}

func (f *fakeIssuer) Issue(ctx context.Context, req *domain.Certificate) (*port.IssuedCertificate, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.issued, nil
}

func (f *fakeIssuer) RenewReplacing(ctx context.Context, req *domain.Certificate, _ []byte) (*port.IssuedCertificate, error) {
	return f.Issue(ctx, req)
}

func testECCertPEM(t *testing.T, fixed time.Time) (certPEM, keyPEM []byte, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := fixed.UTC()
	na := notBefore.Add(90 * 24 * time.Hour)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "acmesvc.test"},
		NotBefore:    notBefore,
		NotAfter:     na,
		DNSNames:     []string{"acmesvc.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	return certPEM, keyPEM, na
}

// testStore is a store together with the data of its default tenant.
type testStore struct {
	*sqlstore.Store
	port.TenantStore
}

func perTenant(i port.Issuer) func(context.Context, Order) (port.Issuer, error) {
	return func(context.Context, Order) (port.Issuer, error) { return i, nil }
}

func testSQLiteStore(t *testing.T) (testStore, func()) {
	t.Helper()
	name := strings.ReplaceAll(t.Name(), "/", "_")
	db, err := sqlstore.Open("sqlite", "file:"+name+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st := sqlstore.New(db, "sqlite")
	return testStore{st, st.Tenant(domain.DefaultTenant)}, func() { _ = db.Close() }
}

func acmeTestRequest(id uuid.UUID) *domain.Certificate {
	return &domain.Certificate{
		ID:             id,
		Name:           id.String(),
		ProviderKind:   domain.ProviderKindACME,
		ACMEProvider:   domain.ACMELetsEncryptStaging,
		ChallengeType:  domain.ChallengeDNS01,
		Domains:        []string{"acmesvc.test"},
		Status:         domain.StatusDraft,
		RenewalEnabled: true,
	}
}

func TestService_IssueACME_notConfigured(t *testing.T) {
	s := &Service{Issuer: perTenant(&fakeIssuer{})}
	err := s.IssueACME(t.Context(), domain.DefaultTenant, uuid.New())
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("got %v", err)
	}
}

func TestService_IssueACME_wrongProvider(t *testing.T) {
	st, cleanup := testSQLiteStore(t)
	defer cleanup()
	id := uuid.New()
	req := acmeTestRequest(id)
	req.ProviderKind = domain.ProviderKindManual
	if err := st.CreateCertificate(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	certPEM, keyPEM, _ := testECCertPEM(t, now)
	s := &Service{
		Store:  st,
		Issuer: perTenant(&fakeIssuer{issued: &port.IssuedCertificate{CertificatePEM: certPEM, PrivateKeyPEM: keyPEM}}),
		Audit:  &audit.Logger{Repo: st},
		Clock:  fixedClock{t: now},
	}
	err := s.IssueACME(auth.WithActor(t.Context(), "op"), domain.DefaultTenant, id)
	if err == nil || !strings.Contains(err.Error(), "not an ACME certificate") {
		t.Fatalf("got %v", err)
	}
}

func TestService_IssueACME_issuerError(t *testing.T) {
	st, cleanup := testSQLiteStore(t)
	defer cleanup()
	id := uuid.New()
	req := acmeTestRequest(id)
	if err := st.CreateCertificate(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	s := &Service{
		Store:  st,
		Issuer: perTenant(&fakeIssuer{err: errors.New("acme down")}),
		Audit:  &audit.Logger{Repo: st},
		Clock:  fixedClock{t: now},
	}
	err := s.IssueACME(auth.WithActor(t.Context(), "op"), domain.DefaultTenant, id)
	if err == nil || err.Error() != "acme down" {
		t.Fatalf("got %v", err)
	}
	got, _ := st.GetCertificate(t.Context(), id)
	if got == nil || got.Status != domain.StatusFailed {
		t.Fatalf("status %v", got)
	}
}

func TestService_IssueACME_success(t *testing.T) {
	st, cleanup := testSQLiteStore(t)
	defer cleanup()
	id := uuid.New()
	req := acmeTestRequest(id)
	if err := st.CreateCertificate(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	certPEM, keyPEM, notAfter := testECCertPEM(t, now)
	s := &Service{
		Store: st,
		Issuer: perTenant(&fakeIssuer{issued: &port.IssuedCertificate{
			CertificatePEM: certPEM,
			PrivateKeyPEM:  keyPEM,
		}}),
		Audit: &audit.Logger{Repo: st},
		Clock: fixedClock{t: now},
	}
	ctx := auth.WithActor(t.Context(), "op")
	if err := s.IssueACME(ctx, domain.DefaultTenant, id); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCertificate(t.Context(), id)
	if err != nil || got == nil || got.Status != domain.StatusIssued {
		t.Fatalf("req %+v err %v", got, err)
	}
	iss, err := st.GetLatestVersion(t.Context(), id)
	if err != nil || iss == nil {
		t.Fatalf("issuance %+v err %v", iss, err)
	}
	if !iss.NotAfter.Equal(notAfter.UTC()) {
		t.Fatalf("notAfter want %v got %v", notAfter.UTC(), iss.NotAfter)
	}
}

func TestService_RenewACME_success(t *testing.T) {
	st, cleanup := testSQLiteStore(t)
	defer cleanup()
	id := uuid.New()
	req := acmeTestRequest(id)
	if err := st.CreateCertificate(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	certPEM, keyPEM, notAfter := testECCertPEM(t, now)
	s := &Service{
		Store: st,
		Issuer: perTenant(&fakeIssuer{issued: &port.IssuedCertificate{
			CertificatePEM: certPEM,
			PrivateKeyPEM:  keyPEM,
		}}),
		Audit: &audit.Logger{Repo: st},
		Clock: clock.Real{},
	}
	ctx := auth.WithActor(t.Context(), "renewal-scheduler")
	if err := s.RenewACME(ctx, domain.DefaultTenant, id); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetCertificate(t.Context(), id)
	if got == nil || got.Status != domain.StatusIssued {
		t.Fatalf("status %+v", got)
	}
	iss, err := st.GetLatestVersion(t.Context(), id)
	if err != nil || iss == nil || !iss.NotAfter.Equal(notAfter.UTC()) {
		t.Fatalf("issuance %+v err %v", iss, err)
	}
}
