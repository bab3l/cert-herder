package sqlstore

import (
	"errors"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestStore_renewalLock(t *testing.T) {
	checkRenewalLock(t, openTestDB(t))
}

func TestStore_renewalCandidates(t *testing.T) {
	checkRenewalCandidates(t, openTestDB(t))
}

// checkRenewalCandidates also covers a certificate that was imported and then given an issuer.
func checkRenewalCandidates(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	lead := 1000
	profile := &domain.Profile{Name: "renewal", NamePatterns: []string{"**"}, RenewalLeadSeconds: &lead}
	must(s.CreateProfile(ctx, profile))
	issuer := &domain.Issuer{Name: "renewal", Type: domain.IssuerACME, Config: []byte(`{}`)}
	must(s.CreateIssuer(ctx, issuer))
	cert := &domain.Certificate{
		Name: "candidate", ProviderKind: domain.ProviderKindManual, Domains: []string{"candidate.test"}, Source: domain.SourceImported,
		Status: domain.StatusDraft, RenewalEnabled: true, KeyExposed: true,
	}
	must(s.CreateCertificate(ctx, cert))
	now := time.Now().UTC().Truncate(time.Millisecond)
	version := func() *domain.CertificateVersion {
		t.Helper()
		v := &domain.CertificateVersion{CertificateID: cert.ID, NotBefore: now, NotAfter: now.Add(time.Hour)}
		must(s.InsertCertificateVersion(ctx, v))
		return v
	}
	exposed := func() bool {
		t.Helper()
		got, err := s.GetCertificate(ctx, cert.ID)
		must(err)
		return got.KeyExposed
	}
	version()
	latest := version()
	if !exposed() {
		t.Error("the mark was cleared by a version with the old key")
	}
	candidate := func() *domain.RenewalCandidate {
		t.Helper()
		rows, err := s.ListRenewalCandidates(ctx)
		must(err)
		for _, r := range rows {
			if r.CertificateID == cert.ID {
				return &r
			}
		}
		return nil
	}
	if candidate() != nil {
		t.Error("a manual certificate is a candidate")
	}
	cert.ProviderKind, cert.ProfileID, cert.IssuerID = domain.ProviderKindACME, &profile.ID, &issuer.ID
	must(s.UpdateCertificate(ctx, cert))
	check := now.Add(time.Minute)
	must(s.SetVersionRenewAfter(ctx, latest.ID, &now, &check))
	got := candidate()
	if got == nil || got.VersionID != latest.ID || got.VersionProvider != "" || got.IssuerID == nil || *got.IssuerID != issuer.ID ||
		got.ProfileLeadSeconds == nil || *got.ProfileLeadSeconds != lead || got.RenewalLeadSeconds != nil ||
		got.RenewAfter == nil || !got.RenewAfter.Equal(now) || got.RenewCheckAt == nil || !got.RenewCheckAt.Equal(check) {
		t.Fatalf("got %+v", got)
	}
	ordered := now.Add(-time.Hour)
	must(s.InsertCertificateVersion(ctx, &domain.CertificateVersion{
		CertificateID: cert.ID, NotBefore: now, NotAfter: now.Add(time.Hour), NewKey: true, ACMEProvider: domain.ACMECustom, CreatedAt: ordered,
	}))
	if got := candidate(); !got.VersionCreatedAt.Equal(ordered) || got.VersionProvider != domain.ACMECustom {
		t.Errorf("ordered at %s from %q", got.VersionCreatedAt, got.VersionProvider)
	}
	if exposed() {
		t.Error("still marked after a version with a new key")
	}
	current, err := s.GetCertificate(ctx, cert.ID)
	must(err)
	current.ProviderKind = domain.ProviderKindInternal
	must(s.UpdateCertificate(ctx, current))
	internal := domain.CertificateVersion{CertificateID: cert.ID, NotBefore: now, NotAfter: now.Add(time.Hour), ProviderKind: domain.ProviderKindInternal}
	forCSR, withKey := internal, internal
	withKey.PrivateKeyPEM = []byte("key")
	must(s.InsertCertificateVersion(ctx, &forCSR))
	if got := candidate(); got != nil {
		t.Errorf("signed for a CSR: got %+v", got)
	}
	must(s.InsertCertificateVersion(ctx, &withKey))
	if got := candidate(); got == nil || got.ProviderKind != domain.ProviderKindInternal || got.VersionKind != domain.ProviderKindInternal {
		t.Errorf("internal: got %+v", got)
	}
	// This update is based on the time before, when the key was exposed.
	if err := s.UpdateCertificate(ctx, cert); !errors.Is(err, port.ErrChanged) {
		t.Errorf("outdated update: %v", err)
	}
}

// checkRenewalLock runs against every supported database.
func checkRenewalLock(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	now := time.Date(2026, 4, 5, 12, 0, 0, 123456789, time.UTC)
	stale := now.Add(-30 * time.Minute)
	req := &domain.Certificate{
		Name: "lock", ProviderKind: domain.ProviderKindACME, Domains: []string{"lock.test"},
		Status: domain.StatusRenewing, RenewalEnabled: true,
	}
	if err := s.CreateCertificate(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertCertificateVersion(ctx, &domain.CertificateVersion{
		CertificateID: req.ID, NotBefore: now, NotAfter: now.Add(time.Hour), ProviderKind: domain.ProviderKindACME,
	}); err != nil {
		t.Fatal(err)
	}
	claim := func(at time.Time, want bool) {
		t.Helper()
		got, err := s.ClaimRenewal(ctx, req.ID, at, stale)
		if err != nil || got != want {
			t.Fatalf("claim got %v want %v err %v", got, want, err)
		}
	}
	claim(now, true)
	claim(now.Add(time.Second), false)

	// Ordinary updates must not drop the lock.
	if err := s.UpdateCertificate(ctx, req); err != nil {
		t.Fatal(err)
	}
	claim(now.Add(time.Second), false)

	// A worker that lost its lock must not release the current one.
	if err := s.FinishRenewal(ctx, req.ID, now.Add(-time.Hour), 0, nil); err != nil {
		t.Fatal(err)
	}
	claim(now.Add(time.Second), false)

	next := now.Add(time.Hour)
	if err := s.FinishRenewal(ctx, req.ID, now, 3, &next); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListRenewalCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range rows {
		if r.CertificateID == req.ID {
			found = true
			if r.RenewalStartedAt != nil || r.NextAttemptAt == nil || !r.NextAttemptAt.Equal(next) || !r.NotBefore.Equal(now) {
				t.Fatalf("scan row %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("a certificate left in renewing must stay visible to the scheduler")
	}
	claim(now.Add(time.Second), true)

	if err := s.SetStatus(ctx, req.ID, domain.StatusRenewing); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		staleBefore time.Time
		status      domain.CertificateStatus
	}{{now, domain.StatusRenewing}, {now.Add(time.Minute), domain.StatusIssued}} {
		if _, err := s.RepairAbandonedRenewals(ctx, tc.staleBefore); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetCertificate(ctx, req.ID)
		if err != nil || got.Status != tc.status || (got.RenewalStartedAt == nil) != (tc.status == domain.StatusIssued) {
			t.Fatalf("status %s, want %s, lock %v, %v", got.Status, tc.status, got.RenewalStartedAt, err)
		}
	}
	// The worker was only slow, and failed. That must still make the next attempt wait.
	if err := s.FinishRenewal(ctx, req.ID, now.Add(time.Second), 4, &next); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetCertificate(ctx, req.ID); err != nil || got.RenewalFailures != 4 || got.RenewalNextAttemptAt == nil {
		t.Fatalf("got %+v %v", got, err)
	}
}
