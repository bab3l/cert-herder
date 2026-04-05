package crypto

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptPassphrase(t *testing.T) {
	pass := "test-passphrase-32-chars-minimum!!"
	plain := []byte(`{"private_key_pem":"-----BEGIN EC PRIVATE KEY-----\nMHc...\n-----END EC PRIVATE KEY-----\n"}`)

	enc, err := EncryptPassphrase(pass, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(enc, plain) {
		t.Fatal("expected ciphertext to differ")
	}
	out, err := DecryptPassphrase(pass, enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatalf("round-trip mismatch")
	}
}

func TestEncryptEmptyPassphraseNoOp(t *testing.T) {
	plain := []byte("hello")
	enc, err := EncryptPassphrase("", plain)
	if err != nil || !bytes.Equal(enc, plain) {
		t.Fatal("empty passphrase should pass through")
	}
	out, err := DecryptPassphrase("", enc)
	if err != nil || !bytes.Equal(out, plain) {
		t.Fatal("decrypt empty pass should pass through")
	}
}
