package storage

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/certtest"
)

func TestPEMToPFXBase64(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pfx-test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"pfx-test.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	b64, err := PEMToPFXBase64(certPEM, nil, keyPEM, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	if len(b64) < 32 {
		t.Fatal("pfx too short")
	}
}

func TestPEMToPFXBase64_Errors(t *testing.T) {
	if _, err := PEMToPFXBase64(nil, nil, nil, "x"); err == nil {
		t.Fatal("expected error")
	}
}

func TestPEMToPFXBase64_ECSEC1Key(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pfx-ec.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"pfx-ec.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ecDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	b64, err := PEMToPFXBase64(certPEM, nil, keyPEM, "ec-pw")
	if err != nil {
		t.Fatal(err)
	}
	if len(b64) < 32 {
		t.Fatal("pfx too short")
	}
}

func TestPEMToPFXBase64_WithChainAndPKCS8Key(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "chain-test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"chain-test.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chainPEM := append(append(certPEM, '\n'), certPEM...)
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})

	b64, err := PEMToPFXBase64(certPEM, chainPEM, keyPEM, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if len(b64) < 32 {
		t.Fatal("pfx too short")
	}
}

func TestParseCertsPEM_InvalidCertBlock(t *testing.T) {
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x01, 0x02}})
	if _, err := parseCertsPEM(bad); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseCertsPEM_SkipsNonCertificate(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "x"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"x"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	mixed := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	mixed = append(mixed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	got, err := parseCertsPEM(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 cert, got %d", len(got))
	}
}

func TestParseAnyPrivateKey_Errors(t *testing.T) {
	_, err := parseAnyPrivateKey([]byte("not pem"))
	if err == nil || !strings.Contains(err.Error(), "no private key PEM") {
		t.Fatalf("got %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	if _, err := parseAnyPrivateKey(certPEM); err == nil {
		t.Fatal("expected error for certificate block")
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	if _, err := parseAnyPrivateKey(ecPEM); err != nil {
		t.Fatal(err)
	}
	// A key for encryption only cannot belong to a certificate here.
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})
	if _, err := parseAnyPrivateKey(edPEM); err == nil || !strings.Contains(err.Error(), "unsupported private key type") {
		t.Fatalf("got %v", err)
	}
}

func TestEncodePFX_iterations(t *testing.T) {
	c := certtest.Server(t, nil, "a.test")
	for _, legacy := range []bool{false, true} {
		file, err := EncodePFX(c.PEM(), nil, c.KeyPEM(t), "a password", legacy)
		if err != nil {
			t.Fatal(err)
		}
		// As a DER integer, for the MAC, the certificates and the key.
		if n := bytes.Count(file, []byte{2, 3, 0x01, 0x86, 0xa0}); n != 3 {
			t.Errorf("legacy %v: 100,000 iterations in %d of 3 places", legacy, n)
		}
		if _, cert, err := pkcs12.Decode(file, "a password"); err != nil || !cert.Equal(c.Certificate) {
			t.Errorf("legacy %v: %v", legacy, err)
		}
	}
}
