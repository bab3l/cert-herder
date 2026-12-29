package acmesvc

import (
	"context"
	stdcrypto "crypto"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Our own CA must not give a certificate that lasts longer than the profile asks for.
func TestService_internalIssuerLifetimeTooLong(t *testing.T) {
	f := newOrderFixture(t)
	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerBuiltin, Config: []byte(`{}`)}
	f.must(f.st.CreateIssuer(t.Context(), issuer))
	lifetime := 3600
	profile := &domain.Profile{Name: "p", Usage: domain.UsageClient, NamePatterns: []string{"**"}, KeyType: "ec256", LifetimeSeconds: &lifetime}
	f.must(f.st.CreateProfile(t.Context(), profile))
	f.edit(func(c *domain.Certificate) {
		c.ProviderKind, c.ACMEProvider, c.IssuerID, c.ProfileID = domain.ProviderKindInternal, "", &issuer.ID, &profile.ID
	})
	c := certtest.Server(t, nil, "acmesvc.test", certtest.Valid(0, 1), certtest.Change(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }))
	f.log.issued = &port.IssuedCertificate{CertificatePEM: c.PEM(), PrivateKeyPEM: c.KeyPEM(t)}
	j, err := f.svc.Enqueue(t.Context(), domain.DefaultTenant, f.id, domain.JobCertIssue)
	f.must(err)
	err = f.svc.JobHandlers(time.Hour)[j.Kind](t.Context(), j)
	if err == nil || !strings.Contains(err.Error(), "longer than the 1h0m0s") {
		t.Fatalf("got %v", err)
	}
	if v := f.latest(); v != nil {
		t.Errorf("stored: %+v", v)
	}
	var invalid domain.InvalidError
	if !errors.As(err, &invalid) {
		t.Error("retrying cannot help")
	}
	if err := checkLifetime(c.Certificate, 0, time.Now()); err != nil {
		t.Errorf("without a lifetime the CA decides: %v", err)
	}
}

// signerFor signs the CSR's key for a day, whatever was asked for.
type signerFor struct {
	port.Signer
	t *testing.T
}

func (s signerFor) Sign(_ context.Context, r port.SignRequest) (*port.SignedCertificate, error) {
	csr, err := crypto.ParseCSR(r.CSR)
	if err != nil {
		return nil, err
	}
	ca := certtest.CA(s.t, nil, "ca")
	leaf := certtest.Server(s.t, ca, r.Names[0], certtest.Valid(0, 1), certtest.WithKey(publicKey{key: csr.PublicKey}))
	return &port.SignedCertificate{CertificatePEM: leaf.PEM()}, nil
}

type publicKey struct {
	stdcrypto.Signer
	key stdcrypto.PublicKey
}

func (p publicKey) Public() stdcrypto.PublicKey { return p.key }

func TestService_signCSRLifetimeTooLong(t *testing.T) {
	f := newOrderFixture(t)
	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerBuiltin, Config: []byte(`{}`)}
	f.must(f.st.CreateIssuer(t.Context(), issuer))
	lifetime := 3600
	profile := &domain.Profile{Name: "p", Usage: domain.UsageServer, NamePatterns: []string{"**"}, KeyType: "ec256", LifetimeSeconds: &lifetime}
	f.must(f.st.CreateProfile(t.Context(), profile))
	f.edit(func(c *domain.Certificate) {
		c.ProviderKind, c.ACMEProvider, c.IssuerID, c.ProfileID = domain.ProviderKindInternal, "", &issuer.ID, &profile.ID
	})
	f.svc.Signer = func(context.Context, port.TenantStore, *domain.Issuer) (port.Signer, error) {
		return signerFor{t: t}, nil
	}
	csr, _, err := crypto.GenerateCSR(&domain.Certificate{Domains: []string{"acmesvc.test"}}, "ec256")
	f.must(err)
	if _, err := f.svc.SignCSR(t.Context(), domain.DefaultTenant, f.id, uuid.Nil, csr, false); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("got %v", err)
	}
}
