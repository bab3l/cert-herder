//go:build integration

package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	leacme "golang.org/x/crypto/acme"

	certcrypto "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/dns"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/integrationtests"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestIntegration_LEStaging_Directory(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &leacme.Client{
		Key:          key,
		DirectoryURL: URLLetsEncryptStaging,
		UserAgent:    "cert-herder-integration/1.0",
	}
	dir, err := client.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if dir.NonceURL == "" || dir.RegURL == "" || dir.OrderURL == "" {
		t.Fatalf("incomplete ACME directory from staging: %+v", dir)
	}
}

// TestIntegration_LEStaging_DNS01_Certificate obtains a certificate from Let's Encrypt **staging**
// using dns-01 and Route 53 against the **real** AWS API (not LocalStack).
//
// Requires CERT_HERDER_INTEGRATION_LE_DOMAIN and CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID
// plus standard AWS credentials for the account that owns the zone.
func TestIntegration_LEStaging_DNS01_Certificate(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.SkipUnlessEnv(t, integrationtests.EnvLetsEncryptDomain)
	integrationtests.SkipUnlessEnv(t, integrationtests.EnvRoute53HostedZoneID)

	domainName := strings.TrimSpace(os.Getenv(integrationtests.EnvLetsEncryptDomain))
	zoneID := strings.TrimSpace(os.Getenv(integrationtests.EnvRoute53HostedZoneID))
	if domainName == "" || zoneID == "" {
		t.Fatal("empty domain or zone id")
	}
	// Normalize hosted zone id (some tools include /hostedzone/ prefix).
	zoneID = strings.TrimPrefix(zoneID, "/hostedzone/")

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()

	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &leacme.Client{
		Key:          accountKey,
		DirectoryURL: URLLetsEncryptStaging,
		UserAgent:    "cert-herder-integration/1.0",
	}

	contact := acmeIntegrationContactURI(domainName)
	if _, err := client.Register(ctx, &leacme.Account{
		Contact: []string{contact},
	}, leacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}

	order, err := client.AuthorizeOrder(ctx, []leacme.AuthzID{{Type: "dns", Value: domainName}})
	if err != nil {
		t.Fatal(err)
	}

	solver, err := dns.NewRoute53Solver(integrationtests.AWSConfig(ctx, t), []dns.Route53Zone{{Domain: domainName, HostedZoneID: zoneID}})
	if err != nil {
		t.Fatal(err)
	}

	var cleanUps []func(context.Context) error
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer ccancel()
		for _, cleanUp := range cleanUps {
			if err := cleanUp(cctx); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})

	for _, azURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, azURL)
		if err != nil {
			t.Fatal(err)
		}
		if authz.Status == leacme.StatusValid {
			continue
		}
		var chal *leacme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "dns-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			t.Fatalf("no dns-01 challenge for %s", authz.Identifier.Value)
		}
		txt, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			t.Fatal(err)
		}
		fqdn := "_acme-challenge." + domainName + "."
		cleanUp, err := solver.Present(ctx, []port.DNS01Record{{FQDN: fqdn, Value: txt}})
		cleanUps = append(cleanUps, cleanUp)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := client.Accept(ctx, chal); err != nil {
			t.Fatal(err)
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			t.Fatal(err)
		}
	}

	ready, err := client.WaitOrder(ctx, order.URI)
	if err != nil {
		t.Fatal(err)
	}
	if ready.Status != leacme.StatusReady {
		t.Fatalf("order status %q, want %q", ready.Status, leacme.StatusReady)
	}

	csrReq := &domain.Certificate{Domains: []string{domainName}}
	csrPEM, _, err := certcrypto.GenerateCSR(csrReq, "ec256")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatal("invalid CSR PEM")
	}

	derChain, _, err := client.CreateOrderCert(ctx, ready.FinalizeURL, block.Bytes, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(derChain) == 0 {
		t.Fatal("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(derChain[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname(domainName); err != nil {
		t.Fatal(err)
	}
	// Staging chain is clearly marked; never accept production issuers from this test.
	iss := strings.ToUpper(leaf.Issuer.String())
	if !strings.Contains(iss, "FAKE") && !strings.Contains(iss, "STAGING") {
		t.Fatalf("expected Let's Encrypt staging issuer, got %q", leaf.Issuer)
	}
}

// acmeIntegrationContactURI returns a mailto: URI for ACME registration.
// CERT_HERDER_INTEGRATION_ACME_CONTACT may be set (with or without mailto:).
// Default is hostmaster@<domain> so Let's Encrypt does not reject example.com contacts.
func acmeIntegrationContactURI(leDomain string) string {
	raw := strings.TrimSpace(os.Getenv(integrationtests.EnvACMEContact))
	if raw != "" {
		low := strings.ToLower(raw)
		if strings.HasPrefix(low, "mailto:") {
			return raw
		}
		return "mailto:" + raw
	}
	d := strings.TrimSuffix(strings.TrimSpace(leDomain), ".")
	return "mailto:hostmaster@" + d
}
