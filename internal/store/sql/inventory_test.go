package sqlstore

import (
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestStore_inventory(t *testing.T) { checkInventory(t, openTestDB(t)) }

// checkStaleUpdates shows that nobody can undo a change they have not seen, or make a path from a name
// that has changed. The certificate belongs to the consumer and goes to the destination.
func checkStaleUpdates(t *testing.T, s testStore, cert *domain.Certificate, dest *domain.Destination, consumer *domain.Consumer) {
	t.Helper()
	ctx := t.Context()
	oldCert, oldDest, oldConsumer := *cert, *dest, *consumer
	profile := &domain.Profile{Name: "stale"}
	issuer := &domain.Issuer{Name: "stale", Type: domain.IssuerACME, Config: []byte(`{}`)}
	zone := &domain.DNSZone{Domain: "stale.test"}
	if err := errors.Join(s.CreateProfile(ctx, profile), s.CreateIssuer(ctx, issuer), s.CreateDNSZone(ctx, zone)); err != nil {
		t.Fatal(err)
	}
	oldProfile, oldIssuer, oldZone := *profile, *issuer, *zone
	if err := errors.Join(s.UpdateCertificate(ctx, cert), s.UpdateDestination(ctx, dest), s.UpdateConsumer(ctx, consumer),
		s.UpdateProfile(ctx, profile), s.UpdateIssuer(ctx, issuer), s.UpdateDNSZone(ctx, zone)); err != nil {
		t.Fatal(err)
	}
	path := func(consumerRevision, destRevision int64) *domain.Certificate {
		c := *cert
		c.ID, c.Name, c.ConsumerRevision = uuid.Nil, uuid.NewString(), consumerRevision
		c.Destinations = []domain.CertificateDestination{{ID: dest.ID, Path: c.Name, Revision: destRevision}}
		return &c
	}
	for name, err := range map[string]error{
		"certificate": s.UpdateCertificate(ctx, &oldCert), "destination": s.UpdateDestination(ctx, &oldDest),
		"consumer": s.UpdateConsumer(ctx, &oldConsumer), "profile": s.UpdateProfile(ctx, &oldProfile),
		"issuer": s.UpdateIssuer(ctx, &oldIssuer), "zone": s.UpdateDNSZone(ctx, &oldZone),
		"path, consumer":    s.CreateCertificate(ctx, path(oldConsumer.Revision, dest.Revision)),
		"path, destination": s.CreateCertificate(ctx, path(consumer.Revision, oldDest.Revision)),
	} {
		if !errors.Is(err, port.ErrChanged) {
			t.Errorf("stale %s: got %v", name, err)
		}
	}
	renamed, moved := *consumer, *dest
	renamed.Name, moved.Config = "renamed", []byte(`{"path_template":"other/{name}"}`)
	if err := s.UpdateConsumer(ctx, &renamed); !errors.Is(err, port.ErrInUse) {
		t.Errorf("renamed a consumer in use: %v", err)
	}
	if err := s.UpdateDestination(ctx, &moved); !errors.Is(err, port.ErrInUse) {
		t.Errorf("moved a destination in use: %v", err)
	}
	current := path(consumer.Revision, dest.Revision)
	if err := s.CreateCertificate(ctx, current); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCertificate(ctx, current.ID); err != nil {
		t.Fatal(err)
	}
}

// checkInventory stores, changes and reads one of each object. It runs against every supported database.
func checkInventory(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	same := func(got, want any, err error) {
		t.Helper()
		must(err)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %+v\nwant %+v", got, want)
		}
	}
	day := 86400
	profile := &domain.Profile{Name: "inv", Usage: domain.UsageClient, KeyType: "ec256", LifetimeSeconds: &day, NamePatterns: []string{"*.a"}}
	must(s.CreateProfile(ctx, profile))
	profile.ReuseKey, profile.RenewalLeadSeconds, profile.LifetimeSeconds = true, &day, nil
	must(s.UpdateProfile(ctx, profile))
	p, err := s.GetProfile(ctx, profile.ID)
	same(p, profile, err)

	issuer := &domain.Issuer{Name: "inv", Type: domain.IssuerACME, Config: []byte(`{"a":1}`), Secrets: domain.Secrets{"x": "1"}}
	must(s.CreateIssuer(ctx, issuer))
	issuer.Secrets = domain.Secrets{"x": "2"}
	must(s.UpdateIssuer(ctx, issuer))
	i, err := s.GetIssuer(ctx, issuer.ID)
	same(i, issuer, err)

	dest := &domain.Destination{Name: "inv", Type: domain.DestinationVaultKV, Config: []byte(`{}`), Secrets: domain.Secrets{"x": "1"}}
	must(s.CreateDestination(ctx, dest))
	dest.Name, dest.Secrets = "inv2", nil
	must(s.UpdateDestination(ctx, dest))
	d, err := s.GetDestination(ctx, dest.ID)
	same(d, dest, err)

	zone := &domain.DNSZone{Provider: domain.ZoneRoute53, Domain: "inv.test", HostedZoneID: "Z1"}
	must(s.CreateDNSZone(ctx, zone))
	zone.Region = "eu-west-1"
	must(s.UpdateDNSZone(ctx, zone))
	z, err := s.GetDNSZone(ctx, zone.ID)
	same(z, zone, err)

	consumer := &domain.Consumer{Name: "inv", NamePatterns: []string{"**"}, ProfileIDs: []uuid.UUID{profile.ID}}
	must(s.CreateConsumer(ctx, consumer))
	consumer.ProfileIDs, consumer.IssuerIDs = nil, []uuid.UUID{issuer.ID}
	must(s.UpdateConsumer(ctx, consumer))
	c, err := s.GetConsumer(ctx, consumer.ID)
	same(c, consumer, err)

	if err := s.CreateProfile(ctx, &domain.Profile{Name: "inv"}); !errors.Is(err, port.ErrExists) {
		t.Errorf("same name twice: %v", err)
	}
	if err := s.DeleteIssuer(ctx, issuer.ID, false); !errors.Is(err, port.ErrInUse) {
		t.Errorf("deleted an issuer in use: %v", err)
	}

	cert := &domain.Certificate{
		Name: "inv", ProviderKind: domain.ProviderKindManual, Domains: []string{"x.test"}, Status: domain.StatusDraft, ConsumerID: &consumer.ID,
		Destinations: []domain.CertificateDestination{{ID: dest.ID, Path: "certs/inv"}},
	}
	must(s.CreateCertificate(ctx, cert))
	got, err := s.GetCertificate(ctx, cert.ID)
	must(err)
	list, err := s.ListCertificates(ctx)
	must(err)
	at := slices.IndexFunc(list, func(c domain.Certificate) bool { return c.ID == cert.ID })
	if !reflect.DeepEqual(got.Destinations, cert.Destinations) || !reflect.DeepEqual(list[at], *got) {
		t.Errorf("got %+v and %+v", got, list[at])
	}

	// Versions stored at the same time still get different numbers.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := s.InsertCertificateVersion(ctx, &domain.CertificateVersion{CertificateID: cert.ID}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	versions, err := s.ListVersions(ctx, cert.ID)
	must(err)
	for n, v := range versions {
		if v.Sequence != int64(8-n) {
			t.Errorf("version %d has sequence %d", n, v.Sequence)
		}
	}
	delivery := &domain.Delivery{VersionID: versions[0].ID, DestinationID: dest.ID, State: domain.DeliveryPending}
	must(s.SaveDelivery(ctx, delivery))
	first := delivery.ID
	delivery.State, delivery.Revision = domain.DeliverySuperseded, "7"
	must(s.SaveDelivery(ctx, delivery))
	deliveries, err := s.ListDeliveries(ctx, cert.ID)
	must(err)
	if len(deliveries) != 1 || deliveries[0].ID != first || deliveries[0].Revision != "7" || deliveries[0].State != domain.DeliverySuperseded {
		t.Errorf("deliveries %+v", deliveries)
	}
	checkStaleUpdates(t, s, cert, dest, consumer)
	must(s.DeleteCertificate(ctx, cert.ID))
	if left, err := s.ListVersions(ctx, cert.ID); err != nil || len(left) != 0 {
		t.Errorf("left %d versions, %v", len(left), err)
	}
}
