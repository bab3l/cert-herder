// Package sqlstore keeps all data in SQLite or PostgreSQL.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"sync"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/keystore"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

// Store is the whole database. Its own methods act across tenants; use [Store.Tenant] for the rest.
type Store struct {
	db      *sqlx.DB
	dialect string
	q       *sqlcgen.Queries

	master  *keystore.MasterKey // nil stores keys unencrypted; see EnableEncryption
	others  []*keystore.MasterKey
	mu      sync.Mutex
	sealers map[domain.TenantID]*keystore.Sealer
}

var (
	_ port.Stores              = (*Store)(nil)
	_ port.CredentialValidator = (*Store)(nil)
	_ port.TenantRepository    = (*Store)(nil)
	_ port.AuditRepository     = (*Store)(nil)
	_ port.SystemRepository    = (*Store)(nil)
	_ port.JobRunner           = (*Store)(nil)
)

// New wraps a database opened with [Open].
func New(db *sqlx.DB, dialect string) *Store {
	s := &Store{db: db, dialect: dialect, sealers: map[domain.TenantID]*keystore.Sealer{}}
	s.q = s.queries(db)
	return s
}

func (s *Store) queries(db sqlcgen.DBTX) *sqlcgen.Queries {
	if s.dialect == dialectPostgres {
		db = postgresDB{db}
	}
	return sqlcgen.New(tracedDB{db, s.dialect})
}

// inTx runs fn in a transaction. fn must use only the queries it is given: SQLite has a single
// connection, so anything else would wait for it forever.
func (s *Store) inTx(ctx context.Context, fn func(q *sqlcgen.Queries) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(s.queries(tx)); err != nil {
		return err
	}
	return tx.Commit()
}

// tenantStore implements [port.TenantStore]. Every query it runs includes the tenant's ID.
type tenantStore struct {
	*Store
	id     domain.TenantID
	tenant string // id as a query parameter
}

// Tenant returns the data of one tenant. An unknown or empty ID has no data and cannot be given any.
func (s *Store) Tenant(id domain.TenantID) port.TenantStore {
	return &tenantStore{Store: s, id: id, tenant: string(id)}
}

func (t *tenantStore) TenantID() domain.TenantID { return t.id }

// convert turns generated rows into domain values.
func convert[R, D any](rows []R, err error, f func(R) (D, error)) ([]D, error) {
	if err != nil {
		return nil, err
	}
	out := make([]D, 0, len(rows))
	for _, r := range rows {
		d, err := f(r)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// keepDamaged makes a conversion report a value that cannot be read in the log only, so that people can
// still see the object and correct or delete it.
func keepDamaged[R, D any](f func(R) (D, error)) func(R) (D, error) {
	return func(r R) (D, error) {
		d, err := f(r)
		if err != nil {
			slog.Error("damaged row", "error", err)
		}
		return d, nil
	}
}

// one converts a single-row result; a missing row is nil without an error.
func one[R, D any](row R, err error, f func(R) (D, error)) (*D, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d, err := f(row)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func newID(id *uuid.UUID) string {
	if *id == uuid.Nil {
		*id = uuid.New()
	}
	return id.String()
}
