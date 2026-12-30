//go:build integration

package sqlstore

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/bab3l/cert-herder/internal/apikey"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/integrationtests"
	"github.com/bab3l/cert-herder/internal/keystore"
	"github.com/bab3l/cert-herder/internal/port"
)

func TestIntegration_Postgres_MigrateAndCertificate(t *testing.T) {
	ctx := t.Context()
	db := privateSchema(t)
	if err := Migrate(ctx, db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(db, dialectPostgres)
	req := &domain.Certificate{
		Name:         "pg-int",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"pg.example"},
		Status:       domain.StatusDraft,
	}
	if err := s.CreateCertificate(ctx, req); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCertificate(ctx, req.ID)
	if err != nil || got == nil || got.Name != req.Name {
		t.Fatalf("get: %v %+v", err, got)
	}
	checkRenewalLock(t, s)
	checkRenewalCandidates(t, s)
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

func TestIntegration_Postgres_IdempotentRequests(t *testing.T) {
	checkIdempotentRequests(t, privateSchema(t), dialectPostgres)
}

func TestIntegration_Postgres_MasterKeyRotation(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkMasterKeyRotation(t, db, dialectPostgres)
}

func TestIntegration_Postgres_Jobs(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkJobs(t, newTestStore(db, dialectPostgres))
}

func TestIntegration_Postgres_HeldDeliveries(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkHeldDeliveries(t, newTestStore(db, dialectPostgres))
}

func TestIntegration_Postgres_CountsForMetrics(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkCounts(t, newTestStore(db, dialectPostgres))
}

func TestIntegration_Postgres_LoginErrorEnds(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkLoginErrorEnds(t, newTestStore(db, dialectPostgres))
}

func TestIntegration_Postgres_Deliveries(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(db, dialectPostgres)
	checkDeliveries(t, s)
	checkLoginAttempts(t, s)

	// Deliveries of two versions of a certificate take turns, or neither would see that it replaces the other.
	c := &domain.Certificate{Name: "locked", ProviderKind: domain.ProviderKindManual, Domains: []string{"x.test"}, Status: domain.StatusIssued}
	d := &domain.Destination{Name: "locked", Type: domain.DestinationVaultKV, Config: []byte(`{}`)}
	v := &domain.CertificateVersion{}
	if err := errors.Join(s.CreateCertificate(t.Context(), c), s.CreateDestination(t.Context(), d)); err != nil {
		t.Fatal(err)
	}
	v.CertificateID = c.ID
	if err := s.InsertCertificateVersion(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Beginx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("UPDATE certificates SET name = name WHERE id = $1", c.ID.String()); err != nil {
		t.Fatal(err)
	}
	saved := make(chan error, 1)
	go func() {
		saved <- s.SaveDelivery(context.WithoutCancel(t.Context()), &domain.Delivery{VersionID: v.ID, DestinationID: d.ID, State: domain.DeliveryDelivered})
	}()
	select {
	case err := <-saved:
		t.Errorf("did not wait for the other delivery: %v", err)
		return
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-saved; err != nil {
		t.Error(err)
	}
}

func TestIntegration_Postgres_Upgrade(t *testing.T) {
	checkUpgrade(t, privateSchema(t), dialectPostgres)
	checkUpgradeFromV010(t, privateSchema(t), dialectPostgres)
}

func TestIntegration_Postgres_CrossTenant(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(db, dialectPostgres)
	checkCrossTenant(t, s)
	checkInventory(t, s)
	checkDamagedRow(t, s)
	checkPathRace(t, s)
	checkImports(t, s)
}

func TestIntegration_Postgres_Orphans(t *testing.T) {
	checkOrphans(t, privateSchema(t), dialectPostgres, "SET session_replication_role = replica", "SET session_replication_role = DEFAULT")
}

// Replicas are separate programs, so this test starts itself several times.
func TestIntegration_Postgres_ReplicasStartTogether(t *testing.T) {
	const dsnVar, keysVar, masterVar = "CH_TEST_REPLICA_DSN", "CH_TEST_REPLICA_KEYS", "CH_TEST_REPLICA_MASTER"
	if dsn := os.Getenv(dsnVar); dsn != "" {
		db, err := Open(dialectPostgres, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
			t.Fatal(err)
		}
		master, err := keystore.ParseMasterKey(os.Getenv(masterVar))
		if err != nil {
			t.Fatal(err)
		}
		s := New(db, dialectPostgres)
		if _, err := s.EnableEncryption(t.Context(), master); err != nil {
			t.Fatal(err)
		}
		if err := BootstrapAPIKeys(t.Context(), s, os.Getenv(keysVar)); err != nil {
			t.Fatal(err)
		}
		return
	}
	db := privateSchema(t)
	var schema string
	if err := db.Get(&schema, "SELECT current_schema()"); err != nil {
		t.Fatal(err)
	}
	key, _, _, err := apikey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	master, err := keystore.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), masterVar+"="+master,
		dsnVar+"=postgres://cert:cert@127.0.0.1:5433/certherder?sslmode=disable&search_path="+schema,
		keysVar+`=[{"name":"boot","key":"`+key+`","expires_at":"2099-01-01T00:00:00Z"}]`)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%v: %s", err, out)
			}
		})
	}
	wg.Wait()
	if list, err := newTestStore(db, dialectPostgres).ListCredentials(t.Context()); err != nil || len(list) != 1 {
		t.Errorf("keys %+v %v", list, err)
	}
}

// checkPathRace renames a consumer while a certificate is getting a path made from its old name.
func checkPathRace(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	consumer := &domain.Consumer{Name: "race", NamePatterns: []string{"**"}}
	dest := &domain.Destination{Name: "race", Type: domain.DestinationVaultKV, Config: []byte("{}")}
	cert := &domain.Certificate{Name: "race", ProviderKind: domain.ProviderKindManual, Domains: []string{"x.test"}, Status: domain.StatusDraft}
	if err := errors.Join(s.CreateConsumer(ctx, consumer), s.CreateDestination(ctx, dest)); err != nil {
		t.Fatal(err)
	}
	cert.ConsumerID, cert.ConsumerRevision = &consumer.ID, consumer.Revision
	if err := s.CreateCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	cert.Destinations = []domain.CertificateDestination{{ID: dest.ID, Path: "race/race", Revision: dest.Revision}}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insertDestinations(ctx, s.queries(tx), cert); err != nil {
		t.Fatal(err)
	}
	renamed := make(chan error, 1)
	go func() {
		c := *consumer
		c.Name = "race2"
		renamed <- s.UpdateConsumer(context.WithoutCancel(ctx), &c)
	}()
	select {
	case err := <-renamed:
		t.Fatalf("the rename did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-renamed; !errors.Is(err, port.ErrInUse) {
		t.Errorf("got %v", err)
	}
}

func TestIntegration_Postgres_Overviews(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkOverviews(t, newTestStore(db, dialectPostgres))
	checkCollections(t, newTestStore(db, dialectPostgres))
}

func TestIntegration_Postgres_Authorities(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkAuthorities(t, newTestStore(db, dialectPostgres))
	checkRevokedVersions(t, newTestStore(db, dialectPostgres))
	checkRevocationEffects(t, newTestStore(db, dialectPostgres))
	checkPendingRevocations(t, newTestStore(db, dialectPostgres))
	checkAuthorityNames(t, newTestStore(db, dialectPostgres))
	checkRevocationOrder(t, newTestStore(db, dialectPostgres))
	var replicas []testStore
	for range 4 {
		replicas = append(replicas, newTestStore(db, dialectPostgres))
	}
	checkAuthorityRaces(t, replicas)
}

func TestIntegration_Postgres_RefusedKeys(t *testing.T) {
	checkRefusedKeys(t, privateSchema(t), dialectPostgres)
}

func TestIntegration_Postgres_RehashAPIKeys(t *testing.T) {
	db := privateSchema(t)
	if err := Migrate(t.Context(), db, dialectPostgres); err != nil {
		t.Fatal(err)
	}
	checkRehash(t, newTestStore(db, dialectPostgres))
}
