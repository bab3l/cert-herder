package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/domain"
	sqlstore "github.com/bab3l/cert-herder/internal/store/sql"
)

func TestServer_largeHeaders(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = newServer(config.Config{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Start()
	defer srv.Close()
	for size, want := range map[int]int{50 << 10: http.StatusOK, 80 << 10: http.StatusRequestHeaderFieldsTooLarge} {
		res, err := http.Get(srv.URL + "/" + strings.Repeat("a", size))
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%d bytes: %d, want %d", size, res.StatusCode, want)
		}
	}
}

// Refusals that arrive while the program stops are in the audit log too.
func TestRun_countsRefusalsToTheEnd(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "x.db")
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_DATABASE_URL", dsn)
	err := run(RunDeps{RunHTTPServer: func(_ config.Config, h http.Handler, drain func()) error {
		send := func() {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
			r.Header.Set("X-API-Key", "x")
			h.ServeHTTP(httptest.NewRecorder(), r)
		}
		send()
		send()
		drain()
		send()
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlstore.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	events, err := sqlstore.New(db, "sqlite").ListRecent(t.Context(), domain.DefaultTenant, 100)
	if err != nil || len(events) != 2 || events[0].Details["refused_in_total"] != "3" {
		t.Errorf("events %+v, %v", events, err)
	}
}
