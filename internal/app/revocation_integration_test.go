//go:build integration

package app

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/integrationtests"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func TestIntegration_RenewWhileRevoking(t *testing.T) {
	f := newComposed(t, nil, nil)
	checkRenewWhileRevoking(t, f.st, []http.Handler{f.h}, 200)
}

func TestIntegration_Postgres_RenewWhileRevoking(t *testing.T) {
	st, replicas := postgresReplicas(t)
	checkRenewWhileRevoking(t, st, replicas, 200)
}

func TestIntegration_Postgres_RevocationsRetriedOnce(t *testing.T) {
	st, _ := postgresReplicas(t)
	checkRetriedOnce(t, st, newRevokingVault(t), 40)
}

// postgresReplicas returns three running services with one new database.
func postgresReplicas(t *testing.T) (*sqlstore.Store, []http.Handler) {
	t.Helper()
	integrationtests.SkipUnlessEnabled(t)
	const server = "127.0.0.1:5433"
	integrationtests.RequireTCP(t, "tcp", server)
	cfg, _, cleanup := testAppDeps(t)
	t.Cleanup(cleanup)
	const dsn = "postgres://cert:cert@" + server + "/certherder?sslmode=disable"
	admin, err := sqlstore.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE") })
	var first *sqlstore.Store
	var replicas []http.Handler
	for range 3 {
		db, err := sqlstore.Open("postgres", dsn+"&search_path="+schema)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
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
		t.Cleanup(func() { cancel(); wait() })
		replicas = append(replicas, h)
	}
	return first, replicas
}

// checkRetriedOnce has many revocations due while several replicas look for work.
func checkRetriedOnce(t *testing.T, st *sqlstore.Store, vault *revokingVault, n int) {
	t.Helper()
	tenant := st.Tenant(domain.DefaultTenant)
	issuer := &domain.Issuer{
		Name: uuid.NewString(), Type: domain.IssuerVaultPKI, Secrets: domain.Secrets{"secret_id": "hush"},
		Config: []byte(`{"address":"` + vault.url + `","mount":"pki","role":"web","auth":{"method":"approle","mount":"approle","role_id":"r"}}`),
	}
	c := &domain.Certificate{Name: uuid.NewString(), Domains: []string{"v.test"}, ProviderKind: domain.ProviderKindInternal, Status: domain.StatusIssued, IssuerID: &issuer.ID}
	if err := tenant.CreateIssuer(t.Context(), issuer); err != nil {
		t.Fatal(err)
	}
	if err := tenant.CreateCertificate(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	var list []*domain.CertificateVersion
	for range n {
		list = append(list, decided(t, tenant, c.ID, issuer.ID, time.Hour, time.Hour))
	}
	for _, v := range list {
		if j := tried(t, tenant, v); j.State != domain.JobSucceeded || j.Attempts != 1 {
			t.Errorf("%+v", j)
		}
	}
	if vault.times() != n {
		t.Errorf("asked %d times about %d versions", vault.times(), n)
	}
}
