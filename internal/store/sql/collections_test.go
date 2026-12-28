package sqlstore

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestStore_collections(t *testing.T) {
	checkCollections(t, openTestDB(t))
}

func checkCollections(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	all := New(s.db, s.dialect)
	// Other checks may have left certificates behind.
	before, err := all.CountUncollected(ctx)
	must(err)
	d := &domain.Destination{Name: "collections", Type: domain.DestinationVaultKV, Config: []byte(`{"address":"https://v.test","mount":"kv","path_template":"{name}"}`)}
	must(s.CreateDestination(ctx, d))
	start := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	cert := func(name string) *domain.Certificate {
		t.Helper()
		c := &domain.Certificate{Name: "collections-" + name, ProviderKind: domain.ProviderKindManual, Domains: []string{name + ".test"}, Status: domain.StatusIssued}
		must(s.CreateCertificate(ctx, c))
		return c
	}
	n := 0
	version := func(c *domain.Certificate, key string) *domain.CertificateVersion {
		t.Helper()
		n++
		v := &domain.CertificateVersion{CertificateID: c.ID, NotBefore: start, NotAfter: start.Add(time.Duration(n) * time.Hour), PrivateKeyPEM: []byte(key)}
		must(s.InsertCertificateVersion(ctx, v))
		return v
	}
	read := func(v *domain.CertificateVersion) {
		t.Helper()
		must(s.RecordKeyRead(ctx, v.CertificateID, v.ID, start))
	}
	deliver := func(v *domain.CertificateVersion, state domain.DeliveryState, at *time.Time) {
		t.Helper()
		must(s.SaveDelivery(ctx, &domain.Delivery{VersionID: v.ID, DestinationID: d.ID, State: state, Path: "p", DeliveredAt: at}))
	}
	of := func(c *domain.Certificate) domain.Collection {
		t.Helper()
		got, err := s.Collections(ctx, &c.ID)
		must(err)
		list, err := s.CertificateOverviews(ctx, &c.ID)
		must(err)
		if (list[0].UncollectedSince == nil) != (got[c.ID].UncollectedSince == nil) {
			t.Errorf("overview %+v, collections %+v", list[0].Collection, got[c.ID])
		}
		return got[c.ID]
	}

	// Nothing issued, never collected, and imported or issued but never fetched.
	none, never := cert("none"), cert("never")
	version(never, "k")
	version(never, "k")
	if a, b := of(none), of(never); a != (domain.Collection{}) || b != (domain.Collection{}) {
		t.Errorf("never collected: %+v %+v", a, b)
	}

	// Two renewals after a download: since the first of them, until the downloaded one expires.
	quick := cert("quick")
	old := version(quick, "k")
	read(old)
	second := version(quick, "k")
	version(quick, "k")
	if c := of(quick); c.CollectedAt != nil || c.UncollectedSince == nil || !c.UncollectedSince.Equal(second.CreatedAt) ||
		!c.CollectedExpiresAt.Equal(old.NotAfter) {
		t.Errorf("quick: %+v, second %v, old %v", c, second.CreatedAt, old.NotAfter)
	}

	// Delivery of the old version counts, delivery of the new one ends it. A failed one does not.
	delivered := cert("delivered")
	first := version(delivered, "k")
	deliver(first, domain.DeliveryDelivered, &start)
	current := version(delivered, "k")
	deliver(current, domain.DeliveryFailed, nil)
	if c := of(delivered); c.UncollectedSince == nil {
		t.Errorf("delivery failed: %+v", c)
	}
	// A certificate whose key is held elsewhere has nothing to collect.
	elsewhere := cert("elsewhere")
	read(version(elsewhere, "k"))
	version(elsewhere, "")
	// Nor does anyone need a revoked one.
	revoked := cert("revoked")
	read(version(revoked, "k"))
	version(revoked, "k")
	must(s.SetStatus(ctx, revoked.ID, domain.StatusRevoked))
	if a, b := of(elsewhere), of(revoked); a.UncollectedSince != nil || b.UncollectedSince != nil {
		t.Errorf("no key or revoked: %+v %+v", a, b)
	}

	count, err := all.CountUncollected(ctx)
	must(err)
	if count.Total != before.Total+2 || count.FirstExpiry.IsZero() || count.FirstExpiry.After(old.NotAfter) {
		t.Errorf("count %+v, before %+v", count, before)
	}
	later := start.Add(time.Minute)
	deliver(current, domain.DeliveryDelivered, &later)
	if c := of(delivered); c.UncollectedSince != nil || c.CollectedAt == nil || !c.CollectedAt.Equal(later) {
		t.Errorf("delivered: %+v", c)
	}

	// Removing a destination deletes its deliveries, but what was delivered there stays collected.
	must(s.DeleteDestination(ctx, d.ID))
	if c := of(delivered); c.UncollectedSince != nil || c.CollectedAt == nil || !c.CollectedAt.Equal(later) {
		t.Errorf("after the destination was removed: %+v", c)
	}

	// Another tenant sees and changes nothing.
	other := &domain.Tenant{Name: "collections"}
	must(all.CreateTenant(ctx, other))
	theirs := all.Tenant(other.ID)
	if got, err := theirs.Collections(ctx, nil); err != nil || len(got) != 0 {
		t.Errorf("another tenant sees %v, %v", got, err)
	}
	if err := theirs.RecordKeyRead(ctx, quick.ID, old.ID, start); err == nil {
		t.Error("another tenant recorded a read")
	}
	if err := s.RecordKeyRead(ctx, never.ID, old.ID, start); err == nil {
		t.Error("read recorded under the wrong certificate")
	}
	if all, err := s.Collections(ctx, nil); err != nil || all[uuid.Nil] != (domain.Collection{}) || all[quick.ID].UncollectedSince == nil {
		t.Errorf("all: %v, %v", all, err)
	}
}
