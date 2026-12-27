// Package certtest makes certificates for tests.
package certtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// Cert is a certificate with its key.
type Cert struct {
	*x509.Certificate
	Key crypto.Signer
}

// Option changes a certificate before it is signed.
type Option func(*x509.Certificate, *crypto.Signer)

// Valid sets the validity in days from now.
func Valid(from, to int) Option {
	return func(c *x509.Certificate, _ *crypto.Signer) {
		c.NotBefore, c.NotAfter = time.Now().AddDate(0, 0, from), time.Now().AddDate(0, 0, to)
	}
}

// Names adds DNS names.
func Names(names ...string) Option {
	return func(c *x509.Certificate, _ *crypto.Signer) { c.DNSNames = append(c.DNSNames, names...) }
}

// Change makes any other change.
func Change(f func(*x509.Certificate)) Option {
	return func(c *x509.Certificate, _ *crypto.Signer) { f(c) }
}

// WithKey uses an existing key.
func WithKey(key crypto.Signer) Option {
	return func(_ *x509.Certificate, k *crypto.Signer) { *k = key }
}

// CA makes a certificate authority, self-signed if parent is nil.
func CA(t testing.TB, parent *Cert, name string, options ...Option) *Cert {
	t.Helper()
	return issue(t, parent, name, append([]Option{Change(func(c *x509.Certificate) { c.IsCA = true })}, options...)...)
}

// Server makes a certificate for the name that is valid for 90 days, self-signed if ca is nil.
func Server(t testing.TB, ca *Cert, name string, options ...Option) *Cert {
	t.Helper()
	return issue(t, ca, name, append([]Option{Names(name)}, options...)...)
}

func issue(t testing.TB, parent *Cert, name string, options ...Option) *Cert {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, BasicConstraintsValid: true}
	var key crypto.Signer
	for _, o := range append([]Option{Valid(-1, 89)}, options...) {
		o(template, &key)
	}
	if key == nil {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	signer := &Cert{Certificate: template, Key: key}
	if parent != nil {
		signer = parent
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer.Certificate, key.Public(), signer.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &Cert{Certificate: cert, Key: key}
}

// PEM returns the certificate.
func (c *Cert) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// KeyPEM returns the private key as PKCS#8.
func (c *Cert) KeyPEM(t testing.TB) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(c.Key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
