//go:build integration

package sqlstore

import (
	"context"
	"testing"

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
