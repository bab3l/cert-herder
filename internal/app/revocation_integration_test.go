//go:build integration

package app

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func TestIntegration_RenewWhileRevoking(t *testing.T) {
	f := newComposed(t, nil, nil)
	checkRenewWhileRevoking(t, f.st, []http.Handler{f.h}, 200)
}

func TestIntegration_Postgres_RenewWhileRevoking(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	const server = "127.0.0.1:5433"
	integrationtests.RequireTCP(t, "tcp", server)
	cfg, _, cleanup := testAppDeps(t)
	defer cleanup()
	const dsn = "postgres://cert:cert@" + server + "/certherder?sslmode=disable"
	admin, err := sqlstore.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE") }()
	var first *sqlstore.Store
	var replicas []http.Handler
	for range 3 {
		db, err := sqlstore.Open("postgres", dsn+"&search_path="+schema)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if err := sqlstore.Migrate(t.Context(), db, "postgres"); err != nil {
			t.Fatal(err)
		}
		st := sqlstore.New(db, "postgres")
		if first == nil {
			first = st
		}
		h, start := Compose(cfg, st)
		ctx, cancel := context.WithCancel(context.Background())
		wait := start(ctx)
		defer func() { cancel(); wait() }()
		replicas = append(replicas, h)
	}
	checkRenewWhileRevoking(t, first, replicas, 200)
}
