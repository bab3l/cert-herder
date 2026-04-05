package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/app"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/httpchallenge"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// RunDeps are injectable boundaries for [run]. Nil function fields use production defaults.
type RunDeps struct {
	LoadConfig     func() (config.Config, error)
	SetupTelemetry func(ctx context.Context, cfg config.Config) (shutdown func(context.Context) error, err error)
	OpenDatabase   func(driver, dsn string) (*sqlx.DB, error)
	Migrate        func(ctx context.Context, db *sqlx.DB, driver string) error
	RunHTTPServer  func(cfg config.Config, h http.Handler) error
	NewHandler     func(cfg config.Config, db *sqlx.DB) http.Handler
}

func run(deps RunDeps) error {
	if deps.LoadConfig == nil {
		deps.LoadConfig = config.Load
	}
	if deps.SetupTelemetry == nil {
		deps.SetupTelemetry = func(ctx context.Context, cfg config.Config) (func(context.Context) error, error) {
			return telemetry.Setup(ctx, cfg.ServiceName, cfg.OTLPEndpoint, nil)
		}
	}
	if deps.OpenDatabase == nil {
		deps.OpenDatabase = sqlstore.Open
	}
	if deps.Migrate == nil {
		deps.Migrate = sqlstore.Migrate
	}
	if deps.RunHTTPServer == nil {
		deps.RunHTTPServer = defaultRunHTTPServer
	}
	if deps.NewHandler == nil {
		deps.NewHandler = defaultNewHandler
	}

	cfg, err := deps.LoadConfig()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	ctx := context.Background()
	shutdownOTel, err := deps.SetupTelemetry(ctx, cfg)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer func() { _ = shutdownOTel(context.Background()) }()

	db, err := deps.OpenDatabase(cfg.DBDriver, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("db open: %w", err)
	}
	defer func() { _ = db.Close() }()

	if err := deps.Migrate(ctx, db, cfg.DBDriver); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	bootSt := sqlstore.New(db, cfg.DBDriver)
	if err := sqlstore.BootstrapAPIKeys(ctx, bootSt, cfg.APIBootstrapJSON); err != nil {
		return fmt.Errorf("api key bootstrap: %w", err)
	}

	h := deps.NewHandler(cfg, db)
	return deps.RunHTTPServer(cfg, h)
}

func defaultNewHandler(cfg config.Config, db *sqlx.DB) http.Handler {
	st := sqlstore.New(db, cfg.DBDriver)
	man := manual.NewSQLBacked(st)
	tokens := httpchallenge.NewMemoryStore()
	alog := &audit.Logger{Repo: st}
	return app.NewHandler(cfg, st, man, tokens, alog)
}

func defaultRunHTTPServer(cfg config.Config, h http.Handler) error {
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", cfg.ListenAddr)
		errCh <- srv.ListenAndServe()
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("server: %w", err)
		}
		return nil
	case <-sig:
	}

	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server: %w", err)
	}
	return nil
}
