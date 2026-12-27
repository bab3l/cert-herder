package vaultclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClient_Down(t *testing.T) {
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/health" || r.Header.Get("X-Vault-Token") != "" || r.Header.Get("X-Vault-Namespace") != "" {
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
	var answer http.HandlerFunc
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r) }))
	defer srv.Close()
	secure := httptest.NewTLSServer(srv.Config.Handler)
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
		{"sealed", srv.URL, says(503, "Vault is sealed"), true},
		{"no active server", srv.URL, says(500, "local node not active but active cluster node not found"), true},
		{"redirect", srv.URL, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(307) }, true},
		{"busy proxy", srv.URL, says(503, "upstream reset"), false},
		{"proxy gave up", srv.URL, says(504, ""), false},
		{"broken connection", srv.URL, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false},
		{"not Vault", srv.URL, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, false},
		{"timeout", srv.URL, func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body) // or the server does not notice that the client has left
			<-r.Context().Done()
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			answer = test.answer
			c := mustNew(t, Config{Address: test.address, AllowHTTP: true, AppRole: &AppRole{RoleID: "r", SecretID: testSecretID}})
			if test.name == "timeout" {
				c.http.Timeout = 50 * time.Millisecond
			}
			var result error
			c.gate = func(context.Context) (func(error), error) { return func(err error) { result = err }, nil }
			if err := get(c, "x"); err == nil || result == nil || Unprocessed(result) != test.want {
				t.Errorf("got %v for %v", !test.want, result)
			}
		})
	}
}

// A server that hangs gets one login. The next waits until the server answers, and is then made at once.
func TestNoLoginAtAServerThatHangs(t *testing.T) {
	f, c, _ := newFake(t)
	c.gate = func(context.Context) (func(error), error) { return func(error) {}, nil }
	hangs := true
	f.loginFail = func(w http.ResponseWriter) bool {
		if hangs {
			vaultError(w, 504, "no answer")
		}
		return hangs
	}
	transport := c.http.Transport
	c.http.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		if hangs && r.URL.Path == "/v1/sys/health" {
			return nil, errors.New("no answer")
		}
		return transport.RoundTrip(r)
	})
	for range 5 {
		if err := get(c, "secret/ok"); !Unavailable(err) {
			t.Errorf("got %v", err)
		}
	}
	wantCounts(t, f, 1, 0)
	hangs = false
	wantOK(t, c)
	wantCounts(t, f, 2, 0)
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
