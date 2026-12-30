package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jmoiron/sqlx"

	"github.com/bab3l/cert-herder/internal/app"
	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/keystore"
	sqlstore "github.com/bab3l/cert-herder/internal/store/sql"
	"github.com/bab3l/cert-herder/internal/telemetry"
	"github.com/bab3l/cert-herder/internal/version"
)

// RunDeps are injectable boundaries for [run]. Nil function fields use production defaults.
// When [RunDeps.NewHandler] is set, the real renewal scheduler is not started; tests or
// alternate entrypoints must start renewal themselves if needed.
type RunDeps struct {
	LoadConfig     func() (config.Config, error)
	SetupTelemetry func(ctx context.Context, cfg config.Config) (shutdown func(context.Context) error, err error)
	OpenDatabase   func(driver, dsn string) (*sqlx.DB, error)
	Migrate        func(ctx context.Context, db *sqlx.DB, driver string) error
	// RunHTTPServer calls drain before it stops serving.
	RunHTTPServer func(cfg config.Config, h http.Handler, drain func()) error
	NewHandler    func(cfg config.Config, db *sqlx.DB) http.Handler
}

func run(deps RunDeps) (err error) {
	shutdownOTel := func(context.Context) error { return nil }
	defer func() {
		if err != nil {
			slog.Error("fatal", "err", err) // while logs can still be exported
		}
		_ = shutdownOTel(context.Background())
	}()
	if deps.LoadConfig == nil {
		deps.LoadConfig = config.Load
	}
	if deps.SetupTelemetry == nil {
		deps.SetupTelemetry = func(ctx context.Context, _ config.Config) (func(context.Context) error, error) {
			return telemetry.Setup(ctx)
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

	cfg, err := deps.LoadConfig()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	if cfg.Auth.Mode == "disabled" {
		slog.Warn("DEVELOPMENT MODE: no login is required; anyone who can reach this service controls it")
	}
	if cfg.Auth.Mode == "basic" {
		if _, err := auth.LoadBcryptUsers(cfg.Auth.BasicUsersFile); err != nil {
			return fmt.Errorf("users file: %w", err)
		}
	}
	if cfg.Auth.Mode == "ldap" && cfg.Auth.LDAPTLS == "none" {
		slog.Warn("LDAP IS NOT ENCRYPTED: whoever can read or change the traffic to the LDAP server can log in as an administrator")
	}
	if cfg.Auth.Mode == "ldap" && cfg.Auth.LDAPAdminGroup == "" {
		slog.Warn("everybody whom CERT_HERDER_LDAP_USER_FILTER finds is an administrator; CERT_HERDER_LDAP_ADMIN_GROUP limits that to a group")
	}
	ctx := context.Background()
	stopTelemetry, err := deps.SetupTelemetry(ctx, cfg)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	shutdownOTel = stopTelemetry

	db, err := deps.OpenDatabase(cfg.DBDriver, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("db open: %w", err)
	}
	defer func() { _ = db.Close() }()

	if err := deps.Migrate(ctx, db, cfg.DBDriver); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	st := sqlstore.New(db, cfg.DBDriver)
	if err := enableEncryption(ctx, st, cfg); err != nil {
		return fmt.Errorf("key encryption: %w", err)
	}
	if err := sqlstore.BootstrapAPIKeys(ctx, st, cfg.APIBootstrapJSON); err != nil {
		return fmt.Errorf("api key bootstrap: %w", err)
	}

	if cfg.MetricsListenAddr != "" {
		stop, _, err := serveMetrics(cfg.MetricsListenAddr)
		if err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
		defer stop()
	}

	var h http.Handler
	drain := func() {}
	if deps.NewHandler != nil {
		h = deps.NewHandler(cfg, db)
	} else {
		var startBG func(context.Context) func()
		var flush func()
		h, startBG, flush = app.Compose(cfg, st)
		defer flush() // after the last request, and before the database is closed
		bgCtx, bgCancel := context.WithCancel(context.Background())
		wait := startBG(bgCtx)
		drain = sync.OnceFunc(func() {
			bgCancel()
			if !waitUpTo(wait, jobShutdownGrace) {
				slog.Warn("stopping while jobs are running; they will be retried after a restart")
			}
		})
		// Also covers a server that failed; runs before the database is closed.
		defer drain()
	}
	return deps.RunHTTPServer(cfg, h, drain)
}

// jobShutdownGrace gives running jobs time to finish. Set the container's stop timeout above it.
const jobShutdownGrace = 40 * time.Second

func waitUpTo(wait func(), d time.Duration) bool {
	done := make(chan struct{})
	go func() { defer close(done); wait() }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

func enableEncryption(ctx context.Context, st *sqlstore.Store, cfg config.Config) error {
	if cfg.MasterKey == "" {
		slog.Warn("DEVELOPMENT MODE: private keys are stored unencrypted")
		return nil
	}
	master, err := keystore.ParseMasterKey(cfg.MasterKey)
	if err != nil {
		return err
	}
	var others []*keystore.MasterKey
	for i, k := range cfg.OtherMasterKeys {
		other, err := keystore.ParseMasterKey(k)
		if err != nil {
			return fmt.Errorf("CERT_HERDER_OTHER_MASTER_KEYS, key %d: %w", i+1, err)
		}
		others = append(others, other)
	}
	n, err := st.EnableEncryption(ctx, master, others...)
	if err != nil {
		return err
	}
	if n > 0 {
		slog.Warn("encrypted private keys that were stored in plaintext; older database backups still contain them", "count", n)
	}
	return nil
}

func newServer(cfg config.Config, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		IdleTimeout:       2 * time.Minute, // longer than proxies usually keep a connection
	}
}

func defaultRunHTTPServer(cfg config.Config, h http.Handler, drain func()) error {
	srv := newServer(cfg, h)

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", cfg.ListenAddr, "version", version.Version)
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

	// Jobs first: the CA validates HTTP-01 through this server.
	drain()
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
