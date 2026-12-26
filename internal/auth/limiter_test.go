package auth

import (
	"fmt"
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

func TestLoginLimiter_memoryIsBounded(t *testing.T) {
	l := NewLoginLimiter()
	r := httptest.NewRequest("POST", "/web/login", nil)
	for i := range 5000 {
		l.Attempt(r, fmt.Sprint("user", i))
	}
	if len(l.m) > maxFailuresPerAddr+1 {
		t.Fatalf("a blocked address created %d entries", len(l.m))
	}
	for i := range 3 * maxLimiterEntries {
		r.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1", i>>16, i>>8&255, i&255)
		l.Attempt(r, "x")
		if len(l.m) > maxLimiterEntries {
			t.Fatalf("%d entries", len(l.m))
		}
	}
}

func TestLoginLimiter_ipv6PrefixIsShared(t *testing.T) {
	l := NewLoginLimiter()
	r := httptest.NewRequest("POST", "/web/login", nil)
	for i := range maxFailuresPerUser {
		r.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:1", i+1)
		l.Attempt(r, "alice")
	}
	r.RemoteAddr = "[2001:db8:1:2::ffff]:1"
	if l.Attempt(r, "alice") {
		t.Fatal("expected the /64 to be limited as one address")
	}
}

func TestLoginLimiter_Cancel(t *testing.T) {
	l := NewLoginLimiter()
	r := httptest.NewRequest("POST", "/web/login", nil)
	for range 3 * maxFailuresPerUser {
		if !l.Attempt(r, "alice") {
			t.Fatal("cancelled attempts must not count")
		}
		l.Cancel(r, "alice")
	}
}
