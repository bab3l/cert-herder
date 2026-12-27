package sqlstore

import (
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestStore_imports(t *testing.T) { checkImports(t, openTestDB(t)) }

// checkImports runs against every supported database.
func checkImports(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	leaf, fingerprint := testLeaf(t, 1)
	newCert := func() *domain.Certificate {
		return &domain.Certificate{Name: uuid.NewString(), ProviderKind: domain.ProviderKindManual, Source: domain.SourceImported,
			Domains: []string{"x.test"}, Status: domain.StatusIssued, KeyExposed: true}
	}
	version := func(leaf string) *domain.CertificateVersion {
		return &domain.CertificateVersion{LeafPEM: []byte(leaf), PrivateKeyPEM: []byte("key"), ProviderKind: domain.ProviderKindManual}
	}

	// Of several imports at the same moment, one wins.
	const attempts = 5
	certs, errs := make([]*domain.Certificate, attempts), make([]error, attempts)
	var wg sync.WaitGroup
	for i := range attempts {
		certs[i] = newCert()
		wg.Go(func() { errs[i] = s.ImportCertificate(ctx, certs[i], version(leaf)) })
	}
	wg.Wait()
	var c *domain.Certificate
	for i, err := range errs {
		switch {
		case err == nil && c == nil:
			c = certs[i]
		case !errors.Is(err, port.ErrStored):
			t.Errorf("import %d: %v", i, err)
		}
	}
	if c == nil {
		t.Fatal("no import succeeded")
	}
	found, err := s.FindVersions(ctx, fingerprint)
	if err != nil || len(found) != 1 || found[0].CertificateID != c.ID || found[0].Sequence != 1 || !found[0].HasPrivateKey {
		t.Fatalf("found %+v, %v", found, err)
	}
	if got, err := s.GetCertificate(ctx, c.ID); err != nil || got.Source != domain.SourceImported || !got.KeyExposed || got.Status != domain.StatusIssued {
		t.Errorf("%+v %v", got, err)
	}

	// Nothing is left of an import that fails halfway.
	other, _ := testLeaf(t, 2)
	taken := newCert()
	taken.Name = c.Name
	if err := s.ImportCertificate(ctx, taken, version(other)); !errors.Is(err, port.ErrExists) {
		t.Errorf("used name: %v", err)
	}
	broken, v := newCert(), version(other)
	v.ID = found[0].ID
	if err := s.ImportCertificate(ctx, broken, v); err == nil {
		t.Error("used version ID was accepted")
	}
	if got, err := s.GetCertificate(ctx, broken.ID); got != nil || err != nil {
		t.Errorf("a certificate without a version was left: %+v %v", got, err)
	}

	stale := *c
	c.KeyExposed = false
	if err := s.AddVersion(ctx, c, version(other), 0); !errors.Is(err, port.ErrChanged) {
		t.Errorf("wrong sequence: %v", err)
	}
	if err := s.AddVersion(ctx, c, version(other), 1); err != nil {
		t.Fatal(err)
	}
	if err := s.AddVersion(ctx, &stale, version(other), 2); !errors.Is(err, port.ErrChanged) {
		t.Errorf("stale certificate: %v", err)
	}
	latest, err := s.GetLatestVersion(ctx, c.ID)
	if err != nil || latest.Sequence != 2 {
		t.Errorf("%+v %v", latest, err)
	}
	if got, err := s.GetCertificate(ctx, c.ID); err != nil || got.KeyExposed || got.Revision != c.Revision {
		t.Errorf("%+v %v", got, err)
	}

	// Another tenant neither finds the certificate nor is stopped by it.
	tenant := &domain.Tenant{Name: "imports-" + uuid.NewString()}
	if err := s.CreateTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	b := s.Tenant(tenant.ID)
	if found, err := b.FindVersions(ctx, fingerprint); err != nil || len(found) != 0 {
		t.Errorf("found %+v, %v", found, err)
	}
	if err := b.AddVersion(ctx, c, version(other), 2); !errors.Is(err, port.ErrChanged) {
		t.Errorf("other tenant: %v", err)
	}
	if err := b.ImportCertificate(ctx, newCert(), version(leaf)); err != nil {
		t.Error(err)
	}
	if err := s.Tenant("nobody").ImportCertificate(ctx, newCert(), version(leaf)); !errors.Is(err, port.ErrBadReference) {
		t.Errorf("unknown tenant: %v", err)
	}
}
