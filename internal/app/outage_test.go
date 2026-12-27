package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

// Another program can lock the database for longer than we are ready to wait.
func TestOutage_SQLiteLocked(t *testing.T) {
	cfg, _, cleanup := testAppDeps(t)
	defer cleanup()
	file := "file:" + filepath.Join(t.TempDir(), "x.db")
	db, err := sqlstore.Open("sqlite", file+"?_pragma=busy_timeout(20)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sqltest.Migrate(t, db, sqlstore.Migrate)
	other, err := sqlstore.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	exec := func(q string) func() {
		return func() {
			if _, err := other.Exec(q); err != nil {
				t.Error(err)
			}
		}
	}
	checkOutage(t, cfg, sqlstore.New(db, "sqlite"), exec("BEGIN EXCLUSIVE"), exec("ROLLBACK"))
}

// checkOutage shows that the worker and everything that looks for work go on after the database was away.
func checkOutage(t *testing.T, cfg config.Config, st *sqlstore.Store, lose, restore func()) {
	t.Helper()
	vault := &vaultServer{entries: map[string]string{}}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	ts := st.Tenant(domain.DefaultTenant)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dest := &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Secrets: domain.Secrets{domain.SecretVaultToken: "t"}}
	must(dest.ValidateVaultKV(domain.VaultKVConfig{Address: srv.URL, Mount: "kv", PathTemplate: "{name}", Auth: domain.VaultAuth{Method: "token"}}, true))
	must(ts.CreateDestination(t.Context(), dest))

	cfg.ACME.RenewalPollInterval = 50 * time.Millisecond
	_, start := compose(cfg, st, 50*time.Millisecond)
	ctx, cancel := context.WithCancel(t.Context())
	wait := start(ctx)
	defer func() { cancel(); wait() }()
	works := func(name string) {
		t.Helper()
		// It is due for renewal, which fails because the CA is not one we know.
		c := &domain.Certificate{
			Name: name, ProviderKind: domain.ProviderKindACME, Domains: []string{name + ".test"}, Status: domain.StatusIssued, RenewalEnabled: true,
			ACMEProvider: domain.ACMECustom, CustomACMEURL: "http://127.0.0.1:1/dir", ChallengeType: domain.ChallengeHTTP01,
			Destinations: []domain.CertificateDestination{{ID: dest.ID, Path: name}},
		}
		must(ts.CreateCertificate(t.Context(), c))
		var made struct {
			PEM string `json:"certificate_pem"`
		}
		must(json.Unmarshal([]byte(uploadBody(t, name+".test")), &made))
		must(ts.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
			CertificateID: c.ID, NotBefore: time.Now().Add(-80 * 24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour), LeafPEM: []byte(made.PEM),
		}))
		renewal := func() bool {
			list, err := ts.ListJobs(t.Context(), c.ID)
			must(err)
			for _, j := range list {
				if j.TargetID == nil && j.Attempts > 0 {
					return true
				}
			}
			return false
		}
		for began := time.Now(); !vault.has(name) || !renewal(); time.Sleep(20 * time.Millisecond) {
			if time.Since(began) > time.Minute {
				t.Fatalf("%s: delivered %v, renewal tried %v", name, vault.has(name), renewal())
			}
		}
	}
	works("before")
	lose()
	time.Sleep(500 * time.Millisecond) // many searches fail
	restore()
	works("after")
}
