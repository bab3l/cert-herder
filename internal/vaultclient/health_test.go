package vaultclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthy(t *testing.T) {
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
	for s, want := range map[int]bool{200: true, 473: true, 429: false, 472: false, 501: false, 503: false, 404: false} {
		status = s
		if got := c.Healthy(expired); got != want {
			t.Errorf("status %d: healthy %v", s, got)
		}
	}
	srv.Close()
	if c.Healthy(t.Context()) {
		t.Error("a server that cannot be reached is healthy")
	}
}
