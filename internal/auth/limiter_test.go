package auth

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestLoginLimiter(t *testing.T) {
	now := time.Now()
	l := NewLoginLimiter()
	l.now = func() time.Time { return now }
	r := httptest.NewRequest("POST", "/web/login", nil)
	for i := range maxFailuresPerUser {
		if !l.Attempt(r, "alice") {
			t.Fatalf("attempt %d blocked", i+1)
		}
	}
	if l.Attempt(r, "alice") {
		t.Fatal("expected alice to be blocked")
	}
	if !l.Attempt(r, "bob") {
		t.Fatal("bob must not be affected")
	}
	other := httptest.NewRequest("POST", "/web/login", nil)
	other.RemoteAddr = "198.51.100.7:1234"
	if !l.Attempt(other, "alice") {
		t.Fatal("alice must not be locked out from another address")
	}
	now = now.Add(loginWindow)
	if !l.Attempt(r, "alice") {
		t.Fatal("expected the block to end")
	}
	l.Succeeded(r, "alice")
	for i := range maxFailuresPerUser {
		if !l.Attempt(r, "alice") {
			t.Fatalf("attempt %d blocked after a successful login", i+1)
		}
	}
}

func TestLoginLimiter_manyUsernames(t *testing.T) {
	l := NewLoginLimiter()
	r := httptest.NewRequest("POST", "/web/login", nil)
	for i := range maxFailuresPerAddr {
		if !l.Attempt(r, string(rune('a'+i))) {
			t.Fatalf("attempt %d blocked", i+1)
		}
	}
	if l.Attempt(r, "someone-new") {
		t.Fatal("expected the address to be blocked")
	}
}
