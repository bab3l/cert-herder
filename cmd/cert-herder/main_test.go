package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/cert-herder/cert-herder/internal/config"

	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func TestRun_InvalidDBDriver(t *testing.T) {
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
	err := run(RunDeps{
		OpenDatabase: func(_, _ string) (*sql.DB, error) { return nil, errors.New("db down") },
	})
	if err == nil || !strings.Contains(err.Error(), "db open") {
		t.Fatalf("got %v", err)
	}
}

func TestRun_MigrateFails(t *testing.T) {
	err := run(RunDeps{
		OpenDatabase: func(driver, dsn string) (*sql.DB, error) {
			return sqlstore.Open("sqlite", "file:mem_migrate_fail?mode=memory&cache=shared")
		},
		Migrate: func(context.Context, *sql.DB, string) error { return errors.New("migrate down") },
	})
	if err == nil || !strings.Contains(err.Error(), "migrate") {
		t.Fatalf("got %v", err)
	}
}

func TestRun_HTTPServerUsesInjectedHandler(t *testing.T) {
	var sawAddr string
	err := run(RunDeps{
		RunHTTPServer: func(cfg config.Config, h http.Handler) error {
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
