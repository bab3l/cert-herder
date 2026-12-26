//go:build integration

package integrationtests

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/dns"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/storage"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// acmeDNSVaultOpts drives runACMEDNS01VaultE2E and runACMEDNS01WithSinksE2E: real Route53, Postgres, Lego issuer, plus a storage sink.
type acmeDNSVaultOpts struct {
	Provider          domain.ACMEProviderName
	Domains           []string
	RequestName       string
	ContactHintDomain string
	// VerifyHostnames are concrete names for x509.VerifyHostname (e.g. e2e.* under a wildcard SAN).
	// If nil, derived via defaultVerifyHostnames(Domains).
	VerifyHostnames []string
	AssertIssuer    func(t *testing.T, leaf *x509.Certificate)
	UserAgentSuffix string
}

func assertLEStagingIssuer(t *testing.T, leaf *x509.Certificate) {
	t.Helper()
	iss := strings.ToUpper(leaf.Issuer.String())
	if !strings.Contains(iss, "FAKE") && !strings.Contains(iss, "STAGING") {
		t.Fatalf("expected Let's Encrypt staging issuer, got %q", leaf.Issuer)
	}
}

func assertGoogleTestIssuer(t *testing.T, leaf *x509.Certificate) {
	t.Helper()
	iss := strings.ToUpper(leaf.Issuer.String())
	if strings.Contains(iss, "LET'S ENCRYPT") || strings.Contains(iss, "FAKE LE") {
		t.Fatalf("unexpected Let's Encrypt issuer for Google test directory: %q", leaf.Issuer)
	}
	if !strings.Contains(iss, "GOOGLE") && !strings.Contains(iss, "GTS") && !strings.Contains(iss, "PKI.GOOG") {
		t.Fatalf("expected Google Trust test CA issuer, got %q", leaf.Issuer)
	}
}

func splitCommaDomains(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if x := strings.TrimSpace(p); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func defaultVerifyHostnames(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			out = append(out, "e2e."+strings.TrimPrefix(d, "*."))
			continue
		}
		out = append(out, d)
	}
	return out
}

func contactDomainForACME(domains []string) string {
	if len(domains) == 0 {
		return "example.com"
	}
	d := strings.TrimPrefix(domains[0], "*.")
	return strings.TrimSuffix(d, ".")
}

func assertCertSANsCoverDomains(t *testing.T, leaf *x509.Certificate, domains []string) {
	t.Helper()
	for _, want := range domains {
		found := false
		for _, got := range leaf.DNSNames {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("leaf DNSNames %v missing requested name %q", leaf.DNSNames, want)
		}
	}
}

// openPostgresIntegrationDB opens Postgres (integration compose port 5433), runs migrations, and returns the store.
func openPostgresIntegrationDB(t *testing.T, ctx context.Context) *sqlstore.Store {
	t.Helper()
	RequireTCP(t, "tcp", "127.0.0.1:5433")
	dsn := strings.TrimSpace(os.Getenv(EnvDatabaseURL))
	if dsn == "" {
		dsn = "postgres://cert:cert@127.0.0.1:5433/certherder?sslmode=disable"
	}
	db, err := sqlstore.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(ctx, db, "postgres"); err != nil {
		t.Fatal(err)
	}
	return sqlstore.New(db, "postgres")
}

// runACMEDNS01WithSinksE2E runs Lego DNS-01 issuance into Postgres, writes to the given sinks, then runs afterIssue
// (e.g. read back Vault or AWS to assert the sink matches the persisted issuance row).
func runACMEDNS01WithSinksE2E(t *testing.T, ctx context.Context, zoneID string, o acmeDNSVaultOpts, st *sqlstore.Store, sinks []port.CertificateSink, afterIssue func(t *testing.T, ctx context.Context, reqID uuid.UUID, iss *domain.CertificateVersion, leaf *x509.Certificate, verify []string)) {
	t.Helper()
	if len(o.Domains) == 0 {
		t.Fatal("domains required")
	}
	if o.AssertIssuer == nil {
		t.Fatal("AssertIssuer required")
	}
	if o.RequestName == "" {
		o.RequestName = "e2e-acme"
	}
	verify := o.VerifyHostnames
	if len(verify) == 0 {
		verify = defaultVerifyHostnames(o.Domains)
	}
	contactBase := o.ContactHintDomain
	if contactBase == "" {
		contactBase = contactDomainForACME(o.Domains)
	}
	ua := "cert-herder-e2e/1.0"
	if o.UserAgentSuffix != "" {
		ua = "cert-herder-e2e/" + o.UserAgentSuffix
	}

	acmeCfg := config.ACMEConfig{
		ContactEmail: ACMEContactEmail(contactBase),
		// Stable per process: multiple E2E tests share the same ACME directory row (by URL+EAB);
		// changing the passphrase between tests would make prior ciphertext undecryptable.
		AccountKeyPassphrase: "e2e-acme-account-key-passphrase",
		RenewalPollInterval:  5 * time.Minute,
		RenewalStaleAfter:    30 * time.Minute,
		UserAgent:            ua,
		EABByDirectory:       nil,
	}

	// The zone's own domain is not known here, so each name stands in for it.
	var zones []dns.Route53Zone
	for _, d := range o.Domains {
		z := dns.Route53Zone{Domain: strings.TrimPrefix(d, "*."), HostedZoneID: zoneID}
		if !slices.Contains(zones, z) {
			zones = append(zones, z)
		}
	}
	solver, err := dns.NewRoute53Solver(AWSConfig(ctx, t), zones)
	if err != nil {
		t.Fatal(err)
	}
	tenant := st.Tenant(domain.DefaultTenant)
	iss := acme.NewIssuer(solver, nil, tenant, acmeCfg)
	alog := &audit.Logger{Repo: st}
	svc := &acmesvc.Service{
		Store:  st,
		Issuer: func(domain.TenantID) port.Issuer { return iss },
		Audit:  alog,
		Sinks:  sinks,
	}

	req := &domain.Certificate{
		Name:           o.RequestName,
		ProviderKind:   domain.ProviderKindACME,
		ACMEProvider:   o.Provider,
		ChallengeType:  domain.ChallengeDNS01,
		Domains:        append([]string(nil), o.Domains...),
		Status:         domain.StatusDraft,
		RenewalEnabled: true,
	}
	if err := tenant.CreateCertificate(ctx, req); err != nil {
		t.Fatal(err)
	}

	actx := auth.WithActor(ctx, "integration-e2e")
	if err := svc.IssueACME(actx, domain.DefaultTenant, req.ID); err != nil {
		t.Fatal(err)
	}

	gotReq, err := tenant.GetCertificate(ctx, req.ID)
	if err != nil || gotReq == nil {
		t.Fatalf("get certificate: %v %+v", err, gotReq)
	}
	if gotReq.Status != domain.StatusIssued {
		t.Fatalf("certificate status %q want %q", gotReq.Status, domain.StatusIssued)
	}

	issRow, err := tenant.GetLatestVersion(ctx, req.ID)
	if err != nil || issRow == nil {
		t.Fatalf("latest version: %v %+v", err, issRow)
	}
	if issRow.PrivateKeyPEM, err = tenant.GetVersionKey(ctx, req.ID, issRow.ID); err != nil {
		t.Fatal(err)
	}
	if len(issRow.LeafPEM) == 0 || len(issRow.PrivateKeyPEM) == 0 {
		t.Fatal("expected non-empty leaf and private key PEM in database")
	}
	leafDB, err := x509.ParseCertificate(pemBlockDER(issRow.LeafPEM))
	if err != nil {
		t.Fatal(err)
	}
	assertCertSANsCoverDomains(t, leafDB, o.Domains)
	for _, hn := range verify {
		if err := leafDB.VerifyHostname(hn); err != nil {
			t.Fatalf("VerifyHostname %q: %v", hn, err)
		}
	}
	o.AssertIssuer(t, leafDB)

	afterIssue(t, ctx, req.ID, issRow, leafDB, verify)
}

func runACMEDNS01VaultE2E(t *testing.T, ctx context.Context, zoneID string, o acmeDNSVaultOpts) {
	t.Helper()
	st := openPostgresIntegrationDB(t, ctx)
	admin := newVaultAdmin(t)
	mount := newKVMount(t, admin, "2")
	dest := newKVDestination(t, newVaultRole(t, admin, mount, nil).client, mount)

	runACMEDNS01WithSinksE2E(t, ctx, zoneID, o, st, nil, func(t *testing.T, ctx context.Context, reqID uuid.UUID, issRow *domain.CertificateVersion, leafDB *x509.Certificate, _ []string) {
		path, err := storage.ExpandPath("certs/{name}", storage.PathValues{Name: o.Domains[0]})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(leafDB.Raw)
		deliverToVault(t, dest, port.DeliveryRequest{
			Path: path, CertificateID: reqID, VersionID: issRow.ID, Sequence: issRow.Sequence,
			Names: leafDB.DNSNames, NotAfter: leafDB.NotAfter, Fingerprint: hex.EncodeToString(sum[:]),
			Certificate: port.StoredCertificate{
				CertificatePEM: issRow.LeafPEM, ChainPEM: issRow.ChainPEM, PrivateKeyPEM: issRow.PrivateKeyPEM,
			},
		}, "1")

		var got struct {
			Data struct {
				Fullchain  string `json:"fullchain"`
				PrivateKey string `json:"private_key"`
			} `json:"data"`
		}
		vaultDo(t, admin, http.MethodGet, mount+"/data/"+path, nil, &got)
		pair, err := tls.X509KeyPair([]byte(got.Data.Fullchain), []byte(got.Data.PrivateKey))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pair.Certificate[0], leafDB.Raw) {
			t.Fatal("vault holds another certificate than the database")
		}
		if len(pair.Certificate) < 2 {
			t.Fatal("fullchain has no intermediate certificate")
		}
	})
}

func pemBlockDER(pemBytes []byte) []byte {
	b, _ := pem.Decode(pemBytes)
	if b == nil {
		return nil
	}
	return b.Bytes
}
