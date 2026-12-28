package metrics_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/metrics"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/renewal"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

const day = 24 * time.Hour

func TestObserve(t *testing.T) {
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
	for i, c := range []struct {
		kind     domain.ProviderKind
		renew    bool
		notAfter time.Duration
	}{
		{domain.ProviderKindACME, true, 20 * day},
		{domain.ProviderKindACME, true, 25 * day},
		{domain.ProviderKindACME, false, 3 * day},
		{domain.ProviderKindManual, true, -day},
	} {
		cert := &domain.Certificate{
			Name: "expiry" + string(rune('a'+i)), ProviderKind: c.kind, Domains: []string{"x.test"}, Status: domain.StatusIssued, RenewalEnabled: c.renew,
		}
		must(st.CreateCertificate(t.Context(), cert))
		must(st.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{CertificateID: cert.ID, NotAfter: time.Now().Add(-90 * day)})) // replaced
		must(st.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{CertificateID: cert.ID, NotAfter: time.Now().Add(c.notAfter)}))
	}
	must(st.EnqueueJob(t.Context(), &domain.Job{Kind: domain.JobCertRenew, SubjectID: uuid.New(), RunAt: time.Now().Add(-time.Hour), MaxAttempts: 3}))

	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerBuiltin, Config: []byte("{}")}
	must(st.CreateIssuer(t.Context(), issuer))
	ca := &domain.Authority{
		ID: uuid.UUID{15: 1}, IssuerID: issuer.ID, State: domain.AuthorityReady, PublicKeyHash: "h", PrivateKeyPEM: []byte("k"), CRLID: "x",
		NotAfter: time.Unix(4e9, 0),
	}
	must(st.CreateAuthorities(t.Context(), []*domain.Authority{ca}, nil))
	must(st.ActivateAuthority(t.Context(), issuer.ID, ca.ID, time.Now()))
	must(st.RecordIssued(t.Context(), &domain.IssuedCertificate{AuthorityID: ca.ID, Serial: "1"}))
	_, err = st.PublishCRL(t.Context(), ca.ID, time.Now(), func(int64, []domain.IssuedCertificate) (*domain.SignedCRL, error) {
		return &domain.SignedCRL{DER: []byte("d"), Number: 1, NextUpdate: time.Unix(3e9, 0)}, nil
	})
	must(err)

	vault := &domain.Issuer{Name: "vault", Type: domain.IssuerVaultPKI, Config: []byte("{}")}
	must(st.CreateIssuer(t.Context(), vault))
	revoked := &domain.Certificate{Name: "revoked", ProviderKind: domain.ProviderKindInternal, IssuerID: &vault.ID, Domains: []string{"x.test"}, Status: domain.StatusIssued}
	must(st.CreateCertificate(t.Context(), revoked))
	must(st.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{CertificateID: revoked.ID, NotAfter: time.Now().Add(day), ProviderKind: domain.ProviderKindInternal, IssuerID: &vault.ID}))
	_, err = st.StartRevocation(t.Context(), port.RevocationRequest{CertificateID: revoked.ID, Reason: domain.RevokedSuperseded, At: time.Now()})
	must(err)

	// A login under way is stored like a failed job, but must not look like one.
	_, err = db.Exec("INSERT INTO jobs (id, tenant_id, kind, subject_id, state, attempts, max_attempts, run_at, locked_until, requested_by, created_at, updated_at) VALUES ('x', ?, 'delivery.login_attempt', 's', 'failed', 1, 1, 0, 0, '', 0, 0)", string(domain.DefaultTenant))
	must(err)

	stop, err := telemetry.Setup(t.Context())
	must(err)
	defer func() { _ = stop(context.WithoutCancel(t.Context())) }()
	end := metrics.Observe(store, renewal.Policy{})
	defer end()
	scrape := func() string {
		rec := httptest.NewRecorder()
		telemetry.MetricsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		return rec.Body.String()
	}
	got := scrape()
	for _, want := range []string{
		`cert_herder_deliveries{state="pending"} 1`, `cert_herder_deliveries{state="retrying"} 1`,
		`cert_herder_deliveries{state="delivered"} 2`, `cert_herder_deliveries{state="failed"} 1`,
		`cert_herder_certificates{acme_provider="",challenge_type="",provider_kind="manual",status="issued"} 6`,
		`cert_herder_acme_in_renewal_window `,
		`cert_herder_certificates_by_expiry{expires_in="14-30d",renewal="automatic"} 2`,
		`cert_herder_certificates_by_expiry{expires_in="1-7d",renewal="manual"} 1`,
		`cert_herder_next_expiry_timestamp_seconds{renewal="automatic"} `, `cert_herder_next_expiry_timestamp_seconds{renewal="manual"} `,
		`cert_herder_jobs{kind="cert.renew",state="queued"} 1`,
		`cert_herder_jobs{kind="cert.issue",state="failed"} 0`, `cert_herder_destination_login_refusals_total{target="vault"} 0`,
		`cert_herder_revocations_pending 1`, `cert_herder_jobs{kind="cert.revoke",state="queued"} 1`,
		`cert_herder_jobs_due{kind="cert.renew"} 1`, `cert_herder_jobs_due{kind="cert.issue"} 0`,
		`cert_herder_ca_expiry_timestamp_seconds{authority_id="00000000-0000-0000-0000-000000000001",role="issuing",state="active"} 4e+09`,
		`cert_herder_ca_certificates_signed{authority_id="00000000-0000-0000-0000-000000000001",role="issuing",state="active"} 1`,
		`cert_herder_ca_crl_expiry_timestamp_seconds{authority_id="00000000-0000-0000-0000-000000000001",role="issuing",state="active"} 3e+09`,
		`cert_herder_jobs_oldest_due_age_seconds{kind="cert.renew"} 3600.`, `cert_herder_jobs_oldest_due_age_seconds{kind="cert.issue"} 0`,
	} {
		if !strings.Contains(got, "\n"+want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
	if strings.Contains(got, "login_attempt") {
		t.Error("counts login attempts as jobs")
	}
	// A second collection does not reach the database.
	_ = db.Close()
	if again := scrape(); !strings.Contains(again, "cert_herder_jobs_due") {
		t.Error("read again at once")
	}
	end()
	if after := scrape(); strings.Contains(after, "cert_herder_jobs_due") {
		t.Error("reports after it was stopped")
	}
	// Without the database, the other metrics remain.
	defer metrics.Observe(store, renewal.Policy{})()
	telemetry.Imported(t.Context(), "created")
	if broken := scrape(); strings.Contains(broken, "cert_herder_jobs_due") || !strings.Contains(broken, "cert_herder_imports_total") {
		t.Errorf("without the database: %s", broken)
	}
}
