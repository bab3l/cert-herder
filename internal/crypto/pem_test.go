package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestMarshalAndParseRSAPrivateKey_PKCS1(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := marshalRSAPrivateKey(key)
	got, err := parseRSAPrivateKey(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	if key.N.Cmp(got.N) != 0 {
		t.Fatal("RSA modulus mismatch after PEM roundtrip")
	}
}

func TestParseRSAPrivateKey_PKCS8(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	got, err := parseRSAPrivateKey(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got.N.Cmp(key.N) != 0 {
		t.Fatal("n mismatch")
	}
}

func TestParseRSAPrivateKey_Errors(t *testing.T) {
	if _, err := parseRSAPrivateKey([]byte("not pem")); err == nil {
		t.Fatal("expected error")
	}
	badType := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	if _, err := parseRSAPrivateKey(badType); err == nil {
		t.Fatal("expected error for wrong PEM type")
	}
}
