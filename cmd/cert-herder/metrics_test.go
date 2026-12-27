package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/config"
)

func TestServeMetrics(t *testing.T) {
	stop, addr, err := serveMetrics("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for path, want := range map[string]int{"/metrics": http.StatusOK, "/": http.StatusNotFound} {
		res, err := http.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
	if _, _, err := serveMetrics(addr); err == nil {
		t.Error("an address in use was accepted")
	}
}

// The address is taken before any work starts, and why the service stops is logged while that is still exported.
func TestRun_metricsAddressInUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_DATABASE_URL", "file:"+filepath.Join(t.TempDir(), "x.db"))
	t.Setenv("CERT_HERDER_METRICS_LISTEN", l.Addr().String())
	var logged bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	atShutdown := ""
	err = run(RunDeps{
		SetupTelemetry: func(context.Context, config.Config) (func(context.Context) error, error) {
			return func(context.Context) error { atShutdown = logged.String(); return nil }, nil
		},
		NewHandler: func(config.Config, *sqlx.DB) http.Handler { t.Error("started"); return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "metrics: ") || !strings.Contains(atShutdown, "msg=fatal") {
		t.Errorf("got %v, logged %s", err, atShutdown)
	}
}
