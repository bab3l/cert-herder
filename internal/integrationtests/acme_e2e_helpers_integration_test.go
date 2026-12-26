//go:build integration

package integrationtests

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	vaultapi "github.com/hashicorp/vault/api"
	"software.sslmate.com/src/go-pkcs12"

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
	d := domains[0]
	if strings.HasPrefix(d, "*.") {
		d = strings.TrimPrefix(d, "*.")
	}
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
func runACMEDNS01WithSinksE2E(t *testing.T, ctx context.Context, zoneID string, o acmeDNSVaultOpts, st *sqlstore.Store, sinks []port.CertificateSink, afterIssue func(t *testing.T, ctx context.Context, reqID uuid.UUID, iss *domain.CertificateIssuance, leaf *x509.Certificate, verify []string)) {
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
	iss := acme.NewIssuer(solver, nil, st, acmeCfg)
	alog := &audit.Logger{Repo: st}
	svc := &acmesvc.Service{
		Repo:   st,
		Issuer: iss,
		Audit:  alog,
		Sinks:  sinks,
	}

	req := &domain.CertRequest{
		Name:           o.RequestName,
		ProviderKind:   domain.ProviderKindACME,
		ACMEProvider:   o.Provider,
		ChallengeType:  domain.ChallengeDNS01,
		Domains:        append([]string(nil), o.Domains...),
		Status:         domain.StatusDraft,
		RenewalEnabled: true,
	}
	if err := st.CreateCertRequest(ctx, req); err != nil {
		t.Fatal(err)
	}

	actx := auth.WithActor(ctx, "integration-e2e")
	if err := svc.IssueACME(actx, req.ID); err != nil {
		t.Fatal(err)
	}

	gotReq, err := st.GetCertRequest(ctx, req.ID)
	if err != nil || gotReq == nil {
		t.Fatalf("get cert request: %v %+v", err, gotReq)
	}
	if gotReq.Status != domain.StatusIssued {
		t.Fatalf("cert request status %q want %q", gotReq.Status, domain.StatusIssued)
	}

	issRow, err := st.GetLatestIssuance(ctx, req.ID)
	if err != nil || issRow == nil {
		t.Fatalf("latest issuance: %v %+v", err, issRow)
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
	RequireTCP(t, "tcp", "127.0.0.1:8200")
	st := openPostgresIntegrationDB(t, ctx)

	vaultAddr := os.Getenv("VAULT_ADDR")
	if vaultAddr == "" {
		vaultAddr = "http://127.0.0.1:8200"
	}
	vaultToken := os.Getenv("VAULT_TOKEN")
	if vaultToken == "" {
		vaultToken = "integration"
	}
	vCfg := vaultapi.DefaultConfig()
	vCfg.Address = vaultAddr
	vClient, err := vaultapi.NewClient(vCfg)
	if err != nil {
		t.Fatal(err)
	}
	vClient.SetToken(vaultToken)

	mount := "kve2e_" + uuid.NewString()[:8]
	var mounted bool
	t.Cleanup(func() {
		if !mounted {
			return
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		if err := vClient.Sys().UnmountWithContext(cctx, mount); err != nil {
			t.Errorf("vault unmount %q: %v", mount, err)
		}
	})
	_, err = vClient.Logical().WriteWithContext(ctx, "sys/mounts/"+mount, map[string]interface{}{
		"type":        "kv",
		"options":     map[string]string{"version": "2"},
		"description": "acme e2e kv v2",
	})
	if err != nil {
		t.Fatal(err)
	}
	mounted = true

	vaultRoot := "e2e_" + strings.ReplaceAll(o.RequestName, " ", "_")
	const pfxPass = "e2e-integration-pfx"
	vaultSink := storage.NewVaultSink(vClient, mount, vaultRoot, pfxPass)

	runACMEDNS01WithSinksE2E(t, ctx, zoneID, o, st, []port.CertificateSink{vaultSink}, func(t *testing.T, ctx context.Context, reqID uuid.UUID, issRow *domain.CertificateIssuance, leafDB *x509.Certificate, verify []string) {
		readPath := mount + "/data/" + vaultRoot + "/" + reqID.String()
		sec, err := vClient.Logical().ReadWithContext(ctx, readPath)
		if err != nil {
			t.Fatal(err)
		}
		if sec == nil || sec.Data == nil {
			t.Fatal("expected vault secret")
		}
		data, _ := sec.Data["data"].(map[string]interface{})
		if data == nil {
			t.Fatalf("unexpected vault response: %#v", sec.Data)
		}
		certStr, _ := data["certificate"].(string)
		chainStr, _ := data["chain"].(string)
		keyStr, _ := data["private_key"].(string)
		pfxB64, _ := data["pfx_base64"].(string)
		if certStr == "" || keyStr == "" || pfxB64 == "" {
			t.Fatalf("vault missing PEM or PFX fields: cert=%d chain=%d key=%d pfx=%d",
				len(certStr), len(chainStr), len(keyStr), len(pfxB64))
		}
		if string(issRow.LeafPEM) != certStr {
			t.Error("vault certificate PEM does not match database issuance leaf PEM")
		}
		if string(issRow.ChainPEM) != chainStr {
			t.Error("vault chain PEM does not match database issuance chain PEM")
		}
		if string(issRow.PrivateKeyPEM) != keyStr {
			t.Error("vault private key PEM does not match database issuance key PEM")
		}

		pfxBytes, err := base64.StdEncoding.DecodeString(pfxB64)
		if err != nil {
			t.Fatal(err)
		}
		privIface, leafPFX, caCerts, err := pkcs12.DecodeChain(pfxBytes, pfxPass)
		if err != nil {
			t.Fatalf("decode PFX: %v", err)
		}
		if leafPFX == nil {
			t.Fatal("PFX decode returned nil leaf certificate")
		}
		for _, hn := range verify {
			if err := leafPFX.VerifyHostname(hn); err != nil {
				t.Fatalf("PFX VerifyHostname %q: %v", hn, err)
			}
		}
		if privIface == nil {
			t.Fatal("PFX decode returned nil private key")
		}
		_ = caCerts
		if leafPFX.SerialNumber.Cmp(leafDB.SerialNumber) != 0 {
			t.Fatalf("PFX leaf serial %v != DB leaf serial %v", leafPFX.SerialNumber, leafDB.SerialNumber)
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
