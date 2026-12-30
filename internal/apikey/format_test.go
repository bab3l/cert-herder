package apikey

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/bab3l/cert-herder/internal/bcryptgate"
)

func TestGenerateAndParse(t *testing.T) {
	full, kid, sec, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(full, "ch_") || kid == "" || sec == "" {
		t.Fatalf("bad parts: %q %q %q", full, kid, sec)
	}
	pk, ps, ok := Parse(full)
	if !ok || pk != kid || ps != sec {
		t.Fatalf("parse: ok=%v pk=%q ps=%q", ok, pk, ps)
	}
	if _, _, ok := Parse("nope"); ok {
		t.Fatal("expected invalid")
	}
}

func TestHashSecret(t *testing.T) {
	matches := func(hash, secret string) bool {
		ok, err := SecretMatches(t.Context(), "id", hash, secret)
		return ok && err == nil
	}
	_, _, random, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	for secret, kind := range map[string]string{random: "sha256:", random[1:]: "$2a$", "deadbeef": "$2a$"} {
		h, err := HashSecret(secret)
		if err != nil || !strings.HasPrefix(h, kind) || strings.Contains(h, secret) {
			t.Errorf("a secret of %d characters: %.7s, %v", len(secret), h, err)
		}
		if !matches(h, secret) || matches(h, secret+"x") || matches(h, "") || matches("", secret) || matches("sha256:", secret) {
			t.Errorf("a secret of %d characters is compared wrongly", len(secret))
		}
		if Outdated(h, secret) {
			t.Errorf("the new hash of a secret of %d characters is outdated", len(secret))
		}
	}
	old, err := bcrypt.GenerateFromPassword([]byte(random), bcrypt.MinCost)
	if err != nil || !matches(string(old), random) || !Outdated(string(old), random) {
		t.Errorf("a hash of an earlier version: %v", err)
	}
}

// bcrypt ignores what follows the first 72 bytes.
func TestSecretMatches_longerThanBcrypt(t *testing.T) {
	secret := strings.Repeat("k", 72)
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for s, want := range map[string]bool{secret: true, secret + "zz": false, secret[:71]: false} {
		if ok, err := SecretMatches(t.Context(), "id", string(hash), s); ok != want || err != nil {
			t.Errorf("%d characters: %t, %v", len(s), ok, err)
		}
	}
}

// A key in use needs no place among those that wait for bcrypt.
func TestSecretMatches_inUse(t *testing.T) {
	hash, err := HashSecret("deadbeef-in-use")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := SecretMatches(t.Context(), "id", hash, "deadbeef-in-use"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if bcryptgate.Keys.Longest() == 0 || bcryptgate.Logins.Longest() != 0 {
		t.Error("the key was not checked with other keys, apart from logins")
	}
	left, leave := context.WithCancel(t.Context())
	leave()
	for range 30 { // bcrypt fails at least sometimes, as it may see a free place first
		if ok, err := SecretMatches(left, "id", hash, "deadbeef-in-use"); !ok || err != nil {
			t.Fatalf("the key waits: %t, %v", ok, err)
		}
	}
}
