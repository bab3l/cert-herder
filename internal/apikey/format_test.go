package apikey

import (
	"strings"
	"testing"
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

func TestHashSecretRoundTrip(t *testing.T) {
	_, _, sec, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	h, err := HashSecret(sec)
	if err != nil {
		t.Fatal(err)
	}
	if !SecretMatches(h, sec) {
		t.Fatal("expected match")
	}
	if SecretMatches(h, sec+"x") {
		t.Fatal("expected mismatch")
	}
}
