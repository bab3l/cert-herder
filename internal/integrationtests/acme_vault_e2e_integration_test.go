//go:build integration

package integrationtests

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/provider/acme"
)

func skipIfRoute53Localstack(t *testing.T) {
	t.Helper()
	if strings.TrimSpace(os.Getenv("CERT_HERDER_INTEGRATION_ROUTE53_LOCALSTACK")) != "" {
		t.Skip("unset CERT_HERDER_INTEGRATION_ROUTE53_LOCALSTACK so Route53 targets real AWS for ACME DNS-01")
	}
}

func requireRoute53Zone(t *testing.T) string {
	t.Helper()
	SkipUnlessEnv(t, EnvRoute53HostedZoneID)
	zoneID := strings.TrimSpace(os.Getenv(EnvRoute53HostedZoneID))
	zoneID = strings.TrimPrefix(zoneID, "/hostedzone/")
	if zoneID == "" {
		t.Fatal("empty hosted zone id")
	}
	return zoneID
}

// TestIntegration_ACMEService_LEStaging_DNS01_Postgres_Vault exercises the production issuance path:
// Lego issuer, Route 53 DNS-01 against real AWS, Let's Encrypt **staging**, Postgres persistence
// of the issuance row, and Vault KV v2 storage of leaf PEM, chain PEM, private key PEM, and
// password-protected PFX (base64).
//
// Requires: docker compose integration stack (Postgres 5433, Vault 8200), CERT_HERDER_INTEGRATION=1,
// CERT_HERDER_INTEGRATION_LE_DOMAIN, CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID, real AWS credentials,
// and CERT_HERDER_INTEGRATION_ROUTE53_LOCALSTACK unset so Route53 uses AWS.
func TestIntegration_ACMEService_LEStaging_DNS01_Postgres_Vault(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvLetsEncryptDomain)
	skipIfRoute53Localstack(t)

	domainName := strings.TrimSpace(os.Getenv(EnvLetsEncryptDomain))
	if domainName == "" {
		t.Fatal("empty domain")
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	runACMEDNS01VaultE2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMELetsEncryptStaging,
		Domains:           []string{domainName},
		RequestName:       "e2e-le-staging",
		ContactHintDomain: domainName,
		AssertIssuer:      assertLEStagingIssuer,
		UserAgentSuffix:   "le-staging",
	})
}

// TestIntegration_ACMEService_GoogleTrustTest_DNS01_Postgres_Vault uses Google's public ACME **test**
// directory with the same Postgres + Vault + Route53 stack as the LE staging E2E.
//
// Requires: CERT_HERDER_INTEGRATION_GOOGLE_TEST_DOMAIN and CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID.
func TestIntegration_ACMEService_GoogleTrustTest_DNS01_Postgres_Vault(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvGoogleTestDomain)
	SkipUnlessEABForDirectoryURL(t, acme.URLGoogleTrustTest)
	skipIfRoute53Localstack(t)

	d := strings.TrimSpace(os.Getenv(EnvGoogleTestDomain))
	if d == "" {
		t.Fatal("empty google test domain")
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	runACMEDNS01VaultE2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMEGoogleTrustTest,
		Domains:           []string{d},
		RequestName:       "e2e-google-test",
		ContactHintDomain: d,
		AssertIssuer:      assertGoogleTestIssuer,
		UserAgentSuffix:   "google-test",
	})
}

// TestIntegration_ACMEService_GoogleTrustTest_Wildcard_DNS01_Postgres_Vault requests a **wildcard** SAN
// (e.g. *.svc.example.com). Verifies a concrete hostname under that wildcard (e2e.<suffix>).
//
// Requires: CERT_HERDER_INTEGRATION_GOOGLE_TEST_WILDCARD (must start with *.) and R53 zone id.
func TestIntegration_ACMEService_GoogleTrustTest_Wildcard_DNS01_Postgres_Vault(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvGoogleTestWildcard)
	SkipUnlessEABForDirectoryURL(t, acme.URLGoogleTrustTest)
	skipIfRoute53Localstack(t)

	w := strings.TrimSpace(os.Getenv(EnvGoogleTestWildcard))
	if w == "" || !strings.HasPrefix(w, "*.") {
		t.Fatalf("wildcard env must look like *.labels.example.com, got %q", w)
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	runACMEDNS01VaultE2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMEGoogleTrustTest,
		Domains:           []string{w},
		RequestName:       "e2e-google-test-wildcard",
		ContactHintDomain: strings.TrimPrefix(w, "*."),
		AssertIssuer:      assertGoogleTestIssuer,
		UserAgentSuffix:   "google-test-wildcard",
	})
}

// TestIntegration_ACMEService_GoogleTrustTest_MultiSAN_DNS01_Postgres_Vault requests multiple FQDNs in one cert.
//
// Requires: CERT_HERDER_INTEGRATION_GOOGLE_TEST_MULTI_SAN=comma,separated,hosts and R53 zone id.
func TestIntegration_ACMEService_GoogleTrustTest_MultiSAN_DNS01_Postgres_Vault(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvGoogleTestMultiSAN)
	SkipUnlessEABForDirectoryURL(t, acme.URLGoogleTrustTest)
	skipIfRoute53Localstack(t)

	raw := strings.TrimSpace(os.Getenv(EnvGoogleTestMultiSAN))
	doms := splitCommaDomains(raw)
	if len(doms) < 2 {
		t.Fatalf("need at least two comma-separated FQDNs in %s", EnvGoogleTestMultiSAN)
	}
	for _, d := range doms {
		if strings.Contains(d, "*") {
			t.Fatalf("multi-SAN test expects concrete FQDNs only, got %q", d)
		}
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	runACMEDNS01VaultE2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMEGoogleTrustTest,
		Domains:           doms,
		RequestName:       "e2e-google-test-multi-san",
		ContactHintDomain: contactDomainForACME(doms),
		AssertIssuer:      assertGoogleTestIssuer,
		UserAgentSuffix:   "google-test-multi-san",
	})
}

// TestIntegration_ACMEService_LEStaging_Wildcard_DNS01_Postgres_Vault is like the LE staging E2E but for a
// wildcard SAN. Requires CERT_HERDER_INTEGRATION_LE_WILDCARD=*.example.com (under your R53 zone).
func TestIntegration_ACMEService_LEStaging_Wildcard_DNS01_Postgres_Vault(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvLetsEncryptWildcard)
	skipIfRoute53Localstack(t)

	w := strings.TrimSpace(os.Getenv(EnvLetsEncryptWildcard))
	if w == "" || !strings.HasPrefix(w, "*.") {
		t.Fatalf("wildcard env must look like *.labels.example.com, got %q", w)
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	runACMEDNS01VaultE2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMELetsEncryptStaging,
		Domains:           []string{w},
		RequestName:       "e2e-le-staging-wildcard",
		ContactHintDomain: strings.TrimPrefix(w, "*."),
		AssertIssuer:      assertLEStagingIssuer,
		UserAgentSuffix:   "le-staging-wildcard",
	})
}

// TestIntegration_ACMEService_LEStaging_MultiSAN_DNS01_Postgres_Vault requests multiple FQDNs on LE staging.
//
// Requires: CERT_HERDER_INTEGRATION_LE_MULTI_SAN=a.example.com,b.example.com
func TestIntegration_ACMEService_LEStaging_MultiSAN_DNS01_Postgres_Vault(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvLetsEncryptMultiSAN)
	skipIfRoute53Localstack(t)

	raw := strings.TrimSpace(os.Getenv(EnvLetsEncryptMultiSAN))
	doms := splitCommaDomains(raw)
	if len(doms) < 2 {
		t.Fatalf("need at least two comma-separated FQDNs in %s", EnvLetsEncryptMultiSAN)
	}
	for _, d := range doms {
		if strings.Contains(d, "*") {
			t.Fatalf("multi-SAN test expects concrete FQDNs only, got %q", d)
		}
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	runACMEDNS01VaultE2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMELetsEncryptStaging,
		Domains:           doms,
		RequestName:       "e2e-le-staging-multi-san",
		ContactHintDomain: contactDomainForACME(doms),
		AssertIssuer:      assertLEStagingIssuer,
		UserAgentSuffix:   "le-staging-multi-san",
	})
}
