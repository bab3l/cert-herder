package sqlstore

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestStore_overviews(t *testing.T) {
	checkOverviews(t, openTestDB(t))
}

func checkOverviews(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	lead := 1000
	profile := &domain.Profile{Name: "overview", NamePatterns: []string{"**"}, RenewalLeadSeconds: &lead}
	must(s.CreateProfile(ctx, profile))
	var destinations []uuid.UUID
	for _, name := range []string{"one", "two"} {
		d := &domain.Destination{Name: name, Type: domain.DestinationVaultKV, Config: []byte(`{"address":"https://v.test","mount":"kv","path_template":"{name}"}`)}
		must(s.CreateDestination(ctx, d))
		destinations = append(destinations, d.ID)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	create := func(name string) *domain.Certificate {
		t.Helper()
		c := &domain.Certificate{
			Name: name, ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMELetsEncrypt, Domains: []string{name + ".test"},
			Status: domain.StatusDraft, RenewalEnabled: true, KeyExposed: true, ProfileID: &profile.ID,
		}
		must(s.CreateCertificate(ctx, c))
		return c
	}
	z, a := create("z"), create("a")
	list, err := s.CertificateOverviews(ctx, nil)
	must(err)
	if len(list) != 2 || list[0].Name != "a" || list[0].VersionID != uuid.Nil || list[0].JobState != "" || list[0].Domains[0] != "a.test" ||
		!list[0].KeyExposed || !list[0].RenewalEnabled || *list[0].ProfileLeadSeconds != lead {
		t.Fatalf("%+v", list)
	}

	deliverTo := func(list ...domain.CertificateDestination) {
		t.Helper()
		c, err := s.GetCertificate(ctx, a.ID)
		must(err)
		c.Destinations = list
		must(s.UpdateCertificate(ctx, c))
	}
	deliverTo(domain.CertificateDestination{ID: destinations[0], Path: "a"}, domain.CertificateDestination{ID: destinations[1], Path: "a"})
	old := &domain.CertificateVersion{CertificateID: a.ID, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)}
	v := &domain.CertificateVersion{CertificateID: a.ID, NotBefore: now, NotAfter: now.Add(time.Hour)}
	must(s.InsertCertificateVersion(ctx, old))
	must(s.InsertCertificateVersion(ctx, v))
	must(s.SaveDelivery(ctx, &domain.Delivery{VersionID: v.ID, DestinationID: destinations[0], State: domain.DeliveryDelivered, Path: "a", DestinationRevision: 1}))
	must(s.SaveDelivery(ctx, &domain.Delivery{VersionID: v.ID, DestinationID: destinations[1], State: domain.DeliveryFailed, LastError: "no", Path: "a", DestinationRevision: 1}))
	must(s.EnqueueJob(ctx, &domain.Job{Kind: domain.JobCertRenew, SubjectID: a.ID, MaxAttempts: 1, RunAt: now, RequestedBy: "x"}))
	one := func() domain.CertificateOverview {
		t.Helper()
		list, err := s.CertificateOverviews(ctx, &a.ID)
		must(err)
		if len(list) != 1 {
			t.Fatalf("%d certificates", len(list))
		}
		return list[0]
	}
	o := one()
	if o.VersionID != v.ID || !o.NotAfter.Equal(v.NotAfter) || o.JobState != domain.JobQueued || len(o.Undelivered) != 1 ||
		o.Undelivered[0] != (domain.Undelivered{DestinationID: destinations[1], State: domain.DeliveryFailed, LastError: "no"}) {
		t.Fatalf("%+v", o)
	}
	// What was said about another path says nothing about this one.
	deliverTo(domain.CertificateDestination{ID: destinations[1], Path: "b"})
	if o := one(); len(o.Undelivered) != 1 || o.Undelivered[0].State != domain.DeliveryPending || o.Undelivered[0].LastError != "" {
		t.Errorf("%+v", o.Undelivered)
	}
	other := &domain.Tenant{Name: "overview"}
	must(New(s.db, s.dialect).CreateTenant(ctx, other))
	if list, err := New(s.db, s.dialect).Tenant(other.ID).CertificateOverviews(ctx, &z.ID); err != nil || len(list) != 0 {
		t.Errorf("another tenant sees %v, %v", list, err)
	}
}
