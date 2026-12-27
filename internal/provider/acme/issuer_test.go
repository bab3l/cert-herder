package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme/acmetest"
)

func TestIssuer_Issue_WrongKind(t *testing.T) {
	i := &Issuer{}
	_, err := i.Issue(context.Background(), &domain.Certificate{ProviderKind: domain.ProviderKindManual})
	if err == nil || errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected non-ErrNotConfigured error, got %v", err)
	}
}

func TestIssuer_Issue_NotConfigured(t *testing.T) {
	i := &Issuer{}
	_, err := i.Issue(context.Background(), &domain.Certificate{
		ProviderKind: domain.ProviderKindACME,
		Domains:      []string{"x.com"},
	})
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("want ErrNotConfigured wrap, got %v", err)
	}
}

func TestIssuer_keys(t *testing.T) {
	ca := acmetest.New(t)
	issue := func(i *Issuer) (*port.IssuedCertificate, crypto.PublicKey) {
		t.Helper()
		got, err := i.Issue(t.Context(), ca.Request("example.com"))
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(got.CertificatePEM, got.PrivateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return got, pair.Leaf.PublicKey
	}
	for keyType, want := range map[string]int{"": 256, "ec256": 256, "ec384": 384, "rsa2048": 2048} {
		i := newTestIssuer(&recorder{})
		i.KeyType = keyType
		first, public := issue(i)
		size := 0
		switch k := public.(type) {
		case *ecdsa.PublicKey:
			size = k.Curve.Params().BitSize
		case *rsa.PublicKey:
			size = k.N.BitLen()
		}
		if size != want {
			t.Errorf("%q: got %d bits", keyType, size)
		}
		i.Key, i.KeyType = first.PrivateKeyPEM, "ec384" // the type is only for new keys
		if _, again := issue(i); !public.(interface{ Equal(crypto.PublicKey) bool }).Equal(again) {
			t.Errorf("%q: the key was not used again", keyType)
		}
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ed)
	if err != nil {
		t.Fatal(err)
	}
	for name, i := range map[string]*Issuer{
		"unusable key": {Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})},
		"damaged key":  {Key: []byte("junk")},
		"unknown type": {KeyType: "dsa"},
	} {
		orders := len(ca.Replaces)
		i.DNS, i.Accounts = &recorder{}, &memAccounts{}
		if _, err := i.Issue(t.Context(), ca.Request("example.com")); err == nil || len(ca.Replaces) != orders {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestIssuer_externalAccount(t *testing.T) {
	right, wrong := bytes.Repeat([]byte("right"), 8), bytes.Repeat([]byte("wrong"), 8)
	hmacKey := base64.RawURLEncoding.EncodeToString(right)
	ca := acmetest.New(t)
	ca.EAB = map[string][]byte{"kid": right}
	req := ca.Request("example.com")
	req.ACMEProvider, req.CustomACMEURL = "", "" // only the issuer says where
	for name, tc := range map[string]struct {
		eab  *config.EABCredentials
		want string
	}{
		"right":     {&config.EABCredentials{Kid: "kid", HMACKeyBase64: hmacKey}, ""},
		"wrong key": {&config.EABCredentials{Kid: "kid", HMACKeyBase64: base64.RawURLEncoding.EncodeToString(wrong)}, "unknown external account"},
		"not valid": {&config.EABCredentials{Kid: "kid", HMACKeyBase64: "%" + hmacKey}, "decode"},
		"missing":   {nil, "eab_key_id"},
	} {
		i := newTestIssuer(&recorder{})
		i.Directory = ca.URL + "/dir"
		if tc.eab != nil {
			i.EABByDir = map[string]config.EABCredentials{i.Directory: *tc.eab}
		}
		_, err := i.Issue(t.Context(), req)
		if (err == nil) != (tc.want == "") || err != nil && (!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), hmacKey)) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
