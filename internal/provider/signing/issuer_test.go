package signing

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

type fakeSigner struct {
	port.Signer
	got port.SignRequest
	err error
}

func (f *fakeSigner) Sign(_ context.Context, r port.SignRequest) (*port.SignedCertificate, error) {
	f.got = r
	return &port.SignedCertificate{CertificatePEM: []byte("leaf"), ChainPEM: []byte("chain")}, f.err
}

func TestIssuer(t *testing.T) {
	long := strings.Repeat("a", 60) + ".example.test"
	cert := &domain.Certificate{ID: uuid.New(), Domains: []string{long, "*.b.test", "münchen.test", "10.0.0.1"}}
	for _, keyType := range []string{"ec256", "ec384", "rsa2048"} {
		s := &fakeSigner{}
		i := &Issuer{Signer: s, KeyType: keyType, Usage: domain.UsageClient, Lifetime: time.Hour}
		first, err := i.Issue(t.Context(), cert)
		if err != nil {
			t.Fatal(err)
		}
		csr := parse(t, s.got.CSR)
		if string(first.CertificatePEM) != "leaf" || string(first.ChainPEM) != "chain" || s.got.CertificateID != cert.ID ||
			s.got.Usage != domain.UsageClient || s.got.Lifetime != time.Hour ||
			!slices.Equal(s.got.Names, []string{long, "*.b.test", "xn--mnchen-3ya.test", "10.0.0.1"}) {
			t.Errorf("%s: asked for %+v", keyType, s.got)
		}
		if csr.Subject.CommonName != "" || len(csr.DNSNames) != 3 || len(csr.IPAddresses) != 1 {
			t.Errorf("%s: CSR for %q %v %v", keyType, csr.Subject.CommonName, csr.DNSNames, csr.IPAddresses)
		}

		i.Key = first.PrivateKeyPEM
		again, err := i.RenewReplacing(t.Context(), cert, []byte("old"))
		if err != nil || string(again.PrivateKeyPEM) != string(first.PrivateKeyPEM) {
			t.Fatalf("%s: another key, %v", keyType, err)
		}
		if next := parse(t, s.got.CSR); string(next.RawSubjectPublicKeyInfo) != string(csr.RawSubjectPublicKeyInfo) {
			t.Errorf("%s: the CSR has another key", keyType)
		}
	}
	refused := errors.New("no")
	if _, err := (&Issuer{Signer: &fakeSigner{err: refused}}).Issue(t.Context(), cert); !errors.Is(err, refused) {
		t.Errorf("got %v", err)
	}
	if _, err := (&Issuer{Signer: &fakeSigner{}, Key: []byte("hush")}).Issue(t.Context(), cert); err == nil || strings.Contains(err.Error(), "hush") {
		t.Errorf("got %v", err)
	}
}

func parse(t *testing.T, csrPEM []byte) *x509.CertificateRequest {
	t.Helper()
	b, _ := pem.Decode(csrPEM)
	if b == nil {
		t.Fatal("no PEM")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	return csr
}
