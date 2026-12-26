//go:build integration

package sqlstore

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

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

func TestIntegration_Postgres_Encryption(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:5433")
	dsn := "postgres://cert:cert@127.0.0.1:5433/certherder?sslmode=disable"
	admin, err := Open(dialectPostgres, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	// A private schema keeps this test's keys away from other tests' data.
	schema := "enc_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE") })
	db, err := Open(dialectPostgres, dsn+"&search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	checkEncryption(t, db, dialectPostgres)
}
