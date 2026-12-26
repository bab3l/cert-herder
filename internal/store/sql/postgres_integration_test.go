//go:build integration

package sqlstore

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/integrationtests"
)

func TestIntegration_Postgres_MigrateAndCertRequest(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:5433")

	ctx := context.Background()
	dsn := "postgres://cert:cert@127.0.0.1:5433/certherder?sslmode=disable"
	db, err := Open(dialectPostgres, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := Migrate(ctx, db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	s := New(db, dialectPostgres)
	req := &domain.CertRequest{
		Name:         "pg-int",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"pg.example"},
		Status:       domain.StatusDraft,
	}
	if err := s.CreateCertRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCertRequest(ctx, req.ID)
	if err != nil || got == nil || got.Name != req.Name {
		t.Fatalf("get: %v %+v", err, got)
	}
	checkRenewalLock(t, s)
}

// privateSchema returns a connection to an empty schema, separate from other tests' data.
func privateSchema(t *testing.T) *sqlx.DB {
	t.Helper()
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:5433")
	dsn := "postgres://cert:cert@127.0.0.1:5433/certherder?sslmode=disable"
	admin, err := Open(dialectPostgres, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE") })
	db, err := Open(dialectPostgres, dsn+"&search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestIntegration_Postgres_Encryption(t *testing.T) {
	checkEncryption(t, privateSchema(t), dialectPostgres)
}

func TestIntegration_Postgres_Jobs(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkJobs(t, New(db, dialectPostgres))
}
