package vaultclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClient_Down(t *testing.T) {
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.URL.Path != "/v1/sys/health" && r.URL.Path != "/v1/auth/token/lookup-self") || r.Header.Get("X-Vault-Token") != "" || r.Header.Get("X-Vault-Namespace") != "" {
			t.Errorf("asked for %s with %v", r.URL.Path, r.Header)
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	c := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t", Namespace: "team"})
	expired, cancel := context.WithCancel(t.Context())
	cancel() // as after a request that took all the time there was
	for s, want := range map[int]bool{200: false, 429: false, 473: false, 403: false, 404: false, 501: true, 502: true, 503: true} {
		status = s
		if got := c.Down(expired); got != want {
			t.Errorf("status %d: down %v", s, got)
		}
	}
	srv.Close()
	if !c.Down(t.Context()) {
		t.Error("a server that cannot be reached is not down")
	}
}

func TestUnprocessed(t *testing.T) {
	secure := httptest.NewTLSServer(nil)
	defer secure.Close()
	gone := httptest.NewServer(nil)
	gone.Close()
	says := func(status int, text string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { vaultError(w, status, text) }
	}
	for _, test := range []struct {
		name, address string
		answer        http.HandlerFunc
		want          bool
	}{
		{"connection refused", gone.URL, nil, true},
		{"unknown host", "http://vault.invalid", nil, true},
		{"untrusted certificate", secure.URL, nil, true},
		{"sealed", "", says(503, "Vault is sealed"), true},
		{"no active server", "", says(500, "local node not active but active cluster node not found"), true},
		{"Vault's own limit", "", says(429, `request path "auth/approle/login": rate limit quota exceeded`), true},
		{"a proxy's limit", "", says(429, "slow down"), false},
		{"redirect", "", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(307) }, true},
		{"busy proxy", "", says(503, "upstream reset"), false},
		{"proxy gave up", "", says(504, ""), false},
		{"broken connection", "", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false},
		{"not Vault", "", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, false},
		{"timeout", "", func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body) // or the server does not notice that the client has left
			<-r.Context().Done()
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.answer != nil {
				srv := httptest.NewServer(test.answer)
				defer srv.Close()
				test.address = srv.URL
			}
			c := mustNew(t, Config{Address: test.address, AllowHTTP: true, AppRole: &AppRole{RoleID: "r", SecretID: testSecretID}})
			if test.name == "timeout" {
				c.http.Timeout = 50 * time.Millisecond
			}
			c.loginAfter = time.Unix(1, 0) // not the first login, which asks for the server's health
			var result error
			c.gate = func(context.Context) (func(error), error) { return func(err error) { result = err }, nil }
			if err := get(c, "x"); err == nil || result == nil || Unprocessed(result) != test.want {
				t.Errorf("got %v for %v", !test.want, result)
			}
		})
	}
}

// A server that is down gets no login, first or later, until it answers again. If it never answers that question,
// logins go on after a while.
func TestNoLoginAtAServerThatIsDown(t *testing.T) {
	f, c, clk := newFake(t)
	c.gate = func(context.Context) (func(error), error) { return func(error) {}, nil }
	hangs, healthy := true, false
	f.loginFail = func(w http.ResponseWriter) bool {
		if hangs {
			vaultError(w, 504, "no answer")
		}
		return hangs
	}
	transport := c.http.Transport
	c.http.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		if !healthy && !strings.HasSuffix(r.URL.Path, "/login") {
			return nil, errors.New("no answer")
		}
		return transport.RoundTrip(r)
	})
	fails := func(logins int) {
		t.Helper()
		for range 5 {
			if err := get(c, "secret/ok"); !Unavailable(err) {
				t.Errorf("got %v", err)
			}
		}
		wantCounts(t, f, logins, 0)
	}
	fails(0)
	healthy = true
	if err := get(c, "secret/ok"); !Unavailable(err) {
		t.Errorf("got %v", err)
	}
	healthy = false
	fails(1)
	clk.advance(maxHold - time.Second)
	fails(1)
	clk.advance(time.Second)
	fails(2) // one try, and then the same wait
	clk.advance(maxHold - time.Second)
	hangs, healthy = false, true
	wantOK(t, c)
	wantCounts(t, f, 3, 0)

	// Only these questions are blocked, and the rest works.
	for _, blocked := range []string{"/sys/health", "/sys/health /auth/token/lookup-self"} {
		f, c, clk = newFake(t)
		transport := c.http.Transport
		c.http.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(blocked, strings.TrimPrefix(r.URL.Path, "/v1")) {
				return nil, errors.New("no answer")
			}
			return transport.RoundTrip(r)
		})
		if strings.Contains(blocked, " ") {
			fails(0)
			clk.advance(maxHold)
		}
		wantOK(t, c)
		wantCounts(t, f, 1, 0)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
