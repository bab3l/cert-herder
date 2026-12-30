//go:build integration

package integrationtests

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/dns"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme"
)

// Settings of the live test. It needs nothing else: no compose stack and no database. The AWS
// credentials come from the usual places and need only the permissions in docs/route53.md.
const (
	EnvLiveNames     = "CERT_HERDER_LIVE_ACME_NAMES"     // comma-separated, e.g. t.example.com,*.t.example.com
	EnvLiveZones     = "CERT_HERDER_LIVE_ACME_ZONES"     // comma-separated domain=ZONEID pairs
	EnvLiveDirectory = "CERT_HERDER_LIVE_ACME_DIRECTORY" // default: Let's Encrypt staging
	EnvLiveEmail     = "CERT_HERDER_LIVE_ACME_EMAIL"     // optional contact
)

func TestLive_ACME_Route53(t *testing.T) {
	SkipUnlessEnv(t, EnvLiveNames)
	SkipUnlessEnv(t, EnvLiveZones)
	names := splitCommaDomains(os.Getenv(EnvLiveNames))
	directory := os.Getenv(EnvLiveDirectory)
	if directory == "" {
		directory = acme.URLLetsEncryptStaging
	}
	var zones []dns.Route53Zone
	for _, pair := range splitCommaDomains(os.Getenv(EnvLiveZones)) {
		name, id, ok := strings.Cut(pair, "=")
		if !ok {
			t.Fatalf("%s: %q is not domain=ZONEID", EnvLiveZones, pair)
		}
		zones = append(zones, dns.Route53Zone{Domain: strings.TrimSpace(name), HostedZoneID: strings.TrimSpace(id)})
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	cfg := AWSConfig(ctx, t)
	solver, err := dns.NewRoute53Solver(cfg, zones)
	if err != nil {
		t.Fatal(err)
	}
	before := challengeValues(t, ctx, cfg, zones)
	iss := acme.NewIssuer(solver, nil, &memAccounts{}, config.ACMEConfig{
		UserAgent: "cert-herder-live-test", ContactEmail: os.Getenv(EnvLiveEmail),
	})
	start := time.Now()
	got, err := iss.Issue(ctx, dnsRequest(directory, names...))
	t.Logf("finished in %s", time.Since(start).Round(time.Second))
	// Checked even if issuing failed.
	for _, v := range challengeValues(t, ctx, cfg, zones) {
		if !slices.Contains(before, v) {
			t.Errorf("left behind: %s", v)
		}
	}
	if err != nil {
		t.Fatal(err)
	}

	leaf := parseLeaf(t, got.CertificatePEM)
	t.Logf("issued by %s, valid until %s, for %v", leaf.Issuer, leaf.NotAfter, leaf.DNSNames)
	assertCertSANsCoverDomains(t, leaf, names)
	if len(leaf.DNSNames) != len(names) {
		t.Errorf("names on the certificate: %v", leaf.DNSNames)
	}
	if directory == acme.URLLetsEncryptStaging {
		assertLEStagingIssuer(t, leaf)
	}
	window, err := iss.RenewalWindow(ctx, port.Directory{URL: directory}, got.CertificatePEM, got.ChainPEM)
	if err != nil {
		t.Errorf("renewal information: %v", err)
	}
	t.Logf("renewal window: %+v", window)
}

// challengeValues lists every challenge TXT value in the zones, as "name value".
func challengeValues(t *testing.T, ctx context.Context, cfg aws.Config, zones []dns.Route53Zone) []string {
	t.Helper()
	var found []string
	for _, z := range zones {
		pages := route53.NewListResourceRecordSetsPaginator(route53.NewFromConfig(cfg), &route53.ListResourceRecordSetsInput{HostedZoneId: aws.String(z.HostedZoneID)})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, rs := range page.ResourceRecordSets {
				if rs.Type == types.RRTypeTxt && strings.HasPrefix(aws.ToString(rs.Name), "_acme-challenge.") {
					for _, rr := range rs.ResourceRecords {
						found = append(found, aws.ToString(rs.Name)+" "+aws.ToString(rr.Value))
					}
				}
			}
		}
	}
	return found
}

func parseLeaf(t *testing.T, leafPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(leafPEM)
	if block == nil {
		t.Fatal("no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
