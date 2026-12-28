package sqlstore

import (
	"io/fs"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// Deliveries made before the upgrade are remembered on the version too.
func TestStore_deliveredAtIsFilledIn(t *testing.T) {
	s := openTestDB(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	d := &domain.Destination{Name: "d", Type: domain.DestinationVaultKV, Config: []byte(`{}`)}
	must(s.CreateDestination(ctx, d))
	c := &domain.Certificate{Name: "c", ProviderKind: domain.ProviderKindManual, Domains: []string{"a.test"}, Status: domain.StatusIssued}
	must(s.CreateCertificate(ctx, c))
	at := time.Now().UTC().Truncate(time.Millisecond)
	v := &domain.CertificateVersion{CertificateID: c.ID, NotBefore: at, NotAfter: at.Add(time.Hour), PrivateKeyPEM: []byte("k")}
	must(s.InsertCertificateVersion(ctx, v))
	must(s.SaveDelivery(ctx, &domain.Delivery{VersionID: v.ID, DestinationID: d.ID, State: domain.DeliveryDelivered, DeliveredAt: &at}))

	sub, err := fs.Sub(embedMigrations, "migrations")
	must(err)
	goose.SetBaseFS(sub)
	must(goose.SetDialect("sqlite3"))
	must(goose.DownToContext(ctx, s.db.DB, ".", 9))
	goose.SetBaseFS(nil)
	must(Migrate(ctx, s.db, s.dialect))
	must(s.DeleteDestination(ctx, d.ID))
	got, err := s.Collections(ctx, &c.ID)
	must(err)
	if collected := got[c.ID].CollectedAt; collected == nil || !collected.Equal(at) {
		t.Errorf("got %+v", got[c.ID])
	}
}
