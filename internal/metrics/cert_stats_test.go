package metrics_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/metrics"
	"github.com/cert-herder/cert-herder/internal/renewal"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

func TestDeliveries(t *testing.T) {
	db, err := sqlstore.Open("sqlite", "file:metrics?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sqltest.Migrate(t, db, sqlstore.Migrate)
	store := sqlstore.New(db, "sqlite")
	st := store.Tenant(domain.DefaultTenant)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dest := &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Config: []byte(`{}`)}
	must(st.CreateDestination(t.Context(), dest))
	for i, d := range []domain.Delivery{
		{}, {State: domain.DeliveryPending, LastError: "sealed"}, {State: domain.DeliveryDelivered}, {State: domain.DeliveryDelivered}, {State: domain.DeliveryFailed, LastError: "no"},
	} {
		name := string(rune('a' + i))
		c := &domain.Certificate{
			Name: name, ProviderKind: domain.ProviderKindManual, Domains: []string{"x.test"}, Status: domain.StatusIssued,
			Destinations: []domain.CertificateDestination{{ID: dest.ID, Path: name}},
		}
		must(st.CreateCertificate(t.Context(), c))
		v := &domain.CertificateVersion{CertificateID: c.ID}
		must(st.InsertCertificateVersion(t.Context(), v))
		if d.State != "" {
			d.VersionID, d.DestinationID, d.Path, d.DestinationRevision = v.ID, dest.ID, name, dest.Revision
			must(st.SaveDelivery(t.Context(), &d))
		}
	}
	rec := httptest.NewRecorder()
	metrics.Handler(store, store, renewal.Policy{}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{`{state="pending"} 1`, `{state="retrying"} 1`, `{state="delivered"} 2`, `{state="failed"} 1`} {
		if !strings.Contains(rec.Body.String(), "cert_herder_deliveries"+want+"\n") {
			t.Errorf("no %s in %s", want, rec.Body)
		}
	}
}
