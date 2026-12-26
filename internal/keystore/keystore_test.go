package keystore

import (
	"errors"
	"strings"
	"testing"
)

func newMaster(t *testing.T) *MasterKey {
	t.Helper()
	s, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMasterKey(s + "\n")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSealer(t *testing.T) {
	m := newMaster(t)
	wrapped, err := m.NewWrappedDataKey("dk1")
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.NewSealer("dk1", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := s.Seal([]byte("secret"), "row:1")
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(stored) || strings.Contains(stored, "secret") {
		t.Fatalf("stored %q", stored)
	}
	if got, err := s.Open(stored, "row:1"); err != nil || string(got) != "secret" {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := s.Open(stored, "row:2"); err == nil {
		t.Fatal("a value moved to another row must not decrypt")
	}
	if _, err := s.Open(stored[:len(stored)-8]+"AAAAAAA=", "row:1"); err == nil {
		t.Fatal("a modified value must not decrypt")
	}
	if _, err := s.Open("plain", "row:1"); err == nil {
		t.Fatal("expected error for plaintext")
	}
	if _, err := newMaster(t).NewSealer("dk1", wrapped); !errors.Is(err, ErrWrongMasterKey) {
		t.Fatalf("wrong master key: %v", err)
	}
}

func TestParseMasterKey_invalid(t *testing.T) {
	for _, in := range []string{"", "not base64!", "c2hvcnQ="} {
		_, err := ParseMasterKey(in)
		if err == nil {
			t.Fatalf("%q accepted", in)
		}
		if in != "" && strings.Contains(err.Error(), in) {
			t.Fatalf("error repeats the key: %v", err)
		}
	}
}
