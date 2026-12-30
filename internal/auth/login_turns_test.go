package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bab3l/cert-herder/internal/bcryptgate"
	"github.com/bab3l/cert-herder/internal/config"
)

func TestLoginLimiter_Begin(t *testing.T) {
	l := NewLoginLimiter()
	from := func(addr string) *http.Request {
		r := httptest.NewRequest("POST", "/web/login", nil)
		r.RemoteAddr = addr + ":1"
		return r
	}
	var ends []func()
	for i := range maxPending {
		end, ok := l.Begin(from(fmt.Sprint("203.0.113.", i)), "alice")
		if !ok {
			t.Fatalf("login %d refused", i+1)
		}
		ends = append(ends, end)
	}
	l.Succeeded(from("192.0.2.1"), "alice")
	try := func(addr, name string, want bool) {
		t.Helper()
		end, ok := l.Begin(from(addr), name)
		if ok != want {
			t.Errorf("%s from %s: %t", name, addr, ok)
		}
		if ok {
			end()
		}
	}
	try("203.0.113.99", "alice", false)
	try("203.0.113.99", "bob", true)
	try("192.0.2.1", "alice", true) // signed in from there before
	ends[0]()
	try("203.0.113.99", "alice", true)
	for _, end := range ends[1:] {
		end()
	}
	if len(l.pending) != 0 {
		t.Errorf("not empty: %v", l.pending)
	}
	for i := range 3 * maxFamiliar {
		l.Succeeded(from("192.0.2.1"), fmt.Sprint(i))
	}
	if len(l.familiar) > maxFamiliar {
		t.Errorf("remembers %d", len(l.familiar))
	}
}

// The time of a refusal does not tell whether the name exists.
func TestLoginLimiter_Delay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewLoginLimiter()
		l.delays = true
		for _, check := range []time.Duration{0, bcryptgate.MaxWait} {
			began := time.Now()
			time.Sleep(check)
			l.Delay(began)
			if d := time.Since(began); d < 2*bcryptgate.MaxWait || d > longestDelay {
				t.Errorf("refused after %s", d)
			}
		}
	})
}

// Logins and API keys do not wait for each other. No test of this package checks an API key.
func TestValidateCredentials_ownGate(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	users := func(string) (map[string]string, error) { return map[string]string{"alice": string(hash)}, nil }
	if _, err := validateBasicCredentials(t.Context(), config.AuthConfig{Mode: "basic"}, "alice", "right", users); err != nil {
		t.Fatal(err)
	}
	if bcryptgate.Logins.Longest() == 0 || bcryptgate.Keys.Longest() != 0 {
		t.Error("the password was not checked with those of other logins")
	}
}
