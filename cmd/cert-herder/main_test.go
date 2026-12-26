package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/config"

	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func TestRun_InvalidDBDriver(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_DB_DRIVER", "mysql")
	err := run(RunDeps{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "config") {
		t.Fatalf("unexpected: %v", err)
	}
}

func TestRun_OpenDatabaseFails(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	err := run(RunDeps{
		OpenDatabase: func(_, _ string) (*sqlx.DB, error) { return nil, errors.New("db down") },
	})
	if err == nil || !strings.Contains(err.Error(), "db open") {
		t.Fatalf("got %v", err)
	}
}

func TestRun_MigrateFails(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	err := run(RunDeps{
		OpenDatabase: func(driver, dsn string) (*sqlx.DB, error) {
			return sqlstore.Open("sqlite", "file:mem_migrate_fail?mode=memory&cache=shared")
		},
		Migrate: func(context.Context, *sqlx.DB, string) error { return errors.New("migrate down") },
	})
	if err == nil || !strings.Contains(err.Error(), "migrate") {
		t.Fatalf("got %v", err)
	}
}

func TestRun_BootstrapFails(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_API_BOOTSTRAP_JSON", "{")
	t.Cleanup(func() { t.Setenv("CERT_HERDER_API_BOOTSTRAP_JSON", "") })
	err := run(RunDeps{
		OpenDatabase: func(driver, dsn string) (*sqlx.DB, error) {
			return sqlstore.Open("sqlite", "file:mem_boot_fail?mode=memory&cache=shared")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "api key bootstrap") {
		t.Fatalf("got %v", err)
	}
}

func TestRun_HTTPServerUsesInjectedHandler(t *testing.T) {
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	var sawAddr string
	// Isolate from default file:cert-herder.db, which races with other packages under -race.
	memDSN := "file:mem_" + strings.ReplaceAll(t.Name(), "/", "_") + "?mode=memory&cache=shared"
	err := run(RunDeps{
		OpenDatabase: func(driver, dsn string) (*sqlx.DB, error) {
			return sqlstore.Open("sqlite", memDSN)
		},
		Migrate: sqlstore.Migrate,
		NewHandler: func(cfg config.Config, db *sqlx.DB) http.Handler {
			return http.NotFoundHandler()
		},
		RunHTTPServer: func(cfg config.Config, h http.Handler, _ func()) error {
			sawAddr = cfg.ListenAddr
			_ = h
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sawAddr == "" {
		t.Fatal("expected listen addr from config")
	}
}
