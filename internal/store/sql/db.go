package sqlstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jmoiron/sqlx"
	"github.com/pressly/goose/v3"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

//go:embed migrations/*.sql
var embedMigrations embed.FS

const (
	dialectSQLite   = "sqlite"
	dialectPostgres = "postgres"
)

// Open returns a sqlx handle for sqlite or postgres.
func Open(driver, dsn string) (*sqlx.DB, error) {
	switch driver {
	case dialectSQLite:
		// SQLite ignores foreign keys unless each connection asks for them.
		options := "_pragma=foreign_keys(1)"
		if !strings.Contains(dsn, "busy_timeout") {
			// Wait for another program, such as one that makes a backup.
			options += "&_pragma=busy_timeout(10000)"
		}
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		db, err := sqlx.Open("sqlite", dsn+sep+options)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
		return db, nil
	case dialectPostgres:
		return sqlx.Open("pgx", dsn)
	default:
		return nil, fmt.Errorf("unsupported sql driver %q", driver)
	}
}

// Migrate applies embedded goose migrations, and the parts of them that need Go.
func Migrate(ctx context.Context, db *sqlx.DB, driver string) error {
	s := New(db, driver)
	return s.exclusive(ctx, func() error { return s.migrate(ctx) })
}

// startupLock is the PostgreSQL advisory lock that replicas starting together take in turn.
const startupLock = 0x63657274 // "cert"

// exclusive runs one replica's startup work at a time. SQLite has no replicas.
func (s *Store) exclusive(ctx context.Context, fn func() error) error {
	if s.dialect != dialectPostgres {
		return fn()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // releases the lock
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", int64(startupLock)); err != nil {
		return fmt.Errorf("wait for other replicas to start: %w", err)
	}
	return fn()
}

func (s *Store) migrate(ctx context.Context) error {
	if err := migrateTo(ctx, s.db, s.dialect, goose.MaxVersion); err != nil {
		return err
	}
	if err := s.fillVersionIdentity(ctx); err != nil {
		return fmt.Errorf("fingerprint existing certificates: %w", err)
	}
	if err := s.reportOrphans(ctx); err != nil {
		return err
	}
	n, err := s.q.CountNameConflicts(ctx)
	if err == nil && n > 0 {
		slog.Warn("certificates created by an older version share a name; rename them to make names unique", "count", n)
	}
	return err
}

// reportOrphans names what migration 007 set aside, until someone deletes the rows.
func (s *Store) reportOrphans(ctx context.Context) error {
	for _, table := range []string{"orphaned_versions", "orphaned_manual_csrs", "orphaned_manual_certs"} {
		var ids []string
		// #nosec G202 -- names are listed above
		if err := s.db.SelectContext(ctx, &ids, "SELECT DISTINCT COALESCE(request_id, '') FROM "+table+" LIMIT 100"); err != nil {
			return err
		}
		if len(ids) > 0 {
			slog.Warn("found data of certificates that no longer exist; delete the rows if they are not needed, but keep the table",
				"table", table, "certificate_ids", ids)
		}
	}
	return nil
}

func migrateTo(ctx context.Context, db *sqlx.DB, driver string, version int64) error {
	sub, err := fs.Sub(embedMigrations, "migrations")
	if err != nil {
		return err
	}
	goose.SetBaseFS(sub)
	defer goose.SetBaseFS(nil)
	d := "sqlite3"
	if driver == dialectPostgres {
		d = "postgres"
	}
	if err := goose.SetDialect(d); err != nil {
		return err
	}
	return goose.UpToContext(ctx, db.DB, ".", version)
}

// fillVersionIdentity computes what migrations 007 and 009 could not. Certificates that cannot be parsed
// are left alone.
func (s *Store) fillVersionIdentity(ctx context.Context) error {
	rows, err := s.q.ListVersionsWithoutIdentity(ctx)
	if err != nil {
		return err
	}
	for _, r := range rows {
		fingerprint, serial := domain.LeafIdentity([]byte(r.LeafPem))
		if fingerprint == "" {
			continue
		}
		if err := s.q.SetVersionIdentity(ctx, sqlcgen.SetVersionIdentityParams{
			Fingerprint: fingerprint, Serial: serial, PublicKeyHash: crypto.CertificateKeyHash([]byte(r.LeafPem)), TenantID: r.TenantID, ID: r.ID,
		}); err != nil {
			return err
		}
	}
	return nil
}

// postgresDB runs the queries generated for SQLite, whose placeholders are ?1 instead of $1.
type postgresDB struct{ db sqlcgen.DBTX }

var placeholder = regexp.MustCompile(`\?(\d+)`)

func dollar(q string) string { return placeholder.ReplaceAllString(q, `$$$1`) }

func (p postgresDB) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return p.db.ExecContext(ctx, dollar(q), args...)
}

func (p postgresDB) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return p.db.PrepareContext(ctx, dollar(q))
}

func (p postgresDB) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return p.db.QueryContext(ctx, dollar(q), args...)
}

func (p postgresDB) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return p.db.QueryRowContext(ctx, dollar(q), args...)
}

func isForeignKeyError(err error) bool {
	return isConstraint(err, "23503", sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY)
}

func isUniqueError(err error) bool {
	return isConstraint(err, "23505", sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY)
}

func isConstraint(err error, pgCode string, sqliteCodes ...int) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == pgCode
	}
	var lite *sqlite.Error
	if errors.As(err, &lite) {
		for _, c := range sqliteCodes {
			if lite.Code() == c {
				return true
			}
		}
	}
	return false
}

// writeError translates the result of an insert or update.
func writeError(err error) error {
	switch {
	case isForeignKeyError(err):
		return port.ErrBadReference
	case isUniqueError(err):
		return port.ErrExists
	}
	return err
}

// changed translates the result of an update that must find the row at a given revision.
func changed(n int64, err error) error {
	if err == nil && n == 0 {
		return port.ErrChanged
	}
	return writeError(err)
}

// updated translates the result of an update that must change one row.
func updated(n int64, err error) error {
	if err == nil && n == 0 {
		return port.ErrNotFound
	}
	return writeError(err)
}

// deleted translates the result of a delete that must remove one row.
func deleted(n int64, err error) error {
	if isForeignKeyError(err) {
		return port.ErrInUse
	}
	return updated(n, err)
}
