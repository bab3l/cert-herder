//go:build integration

package integrationtests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/dns"
	"github.com/bab3l/cert-herder/internal/dns/route53test"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme"
)

const (
	pebbleDirectory = "https://127.0.0.1:14000/dir"
	challtestsrvAPI = "http://127.0.0.1:8055"
	challtestsrvDNS = "127.0.0.1:8053"
)

// memAccounts is an ACME account store in memory.
type memAccounts struct{ rows sync.Map }

func (m *memAccounts) GetACMEAccountKeyEnc(_ context.Context, dir, kid string) (uuid.UUID, []byte, error) {
	enc, _ := m.rows.Load(dir + "|" + kid)
	b, _ := enc.([]byte)
	return uuid.Nil, b, nil
}

func (m *memAccounts) SaveACMEAccountKeyEnc(_ context.Context, dir, kid string, enc []byte) error {
	m.rows.Store(dir+"|"+kid, enc)
	return nil
}

func dnsRequest(directory string, names ...string) *domain.Certificate {
	return &domain.Certificate{
		ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMECustom, CustomACMEURL: directory,
		ChallengeType: domain.ChallengeDNS01, Domains: names,
	}
}

func challtestsrv(t *testing.T, path string, body map[string]string) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(challtestsrvAPI+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Error(err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("challtestsrv %s: %s", path, resp.Status)
	}
}

// pebbleSetup returns an issuer whose Route 53 is fake, but whose records are really served by
// the DNS server Pebble uses, once each change is in sync.
func pebbleSetup(t *testing.T) (*acme.Issuer, *route53test.Server) {
	t.Helper()
	SkipUnlessEnabled(t)
	RequireTCP(t, "tcp", "127.0.0.1:14000")
	RequireTCP(t, "tcp", "127.0.0.1:8055")
	t.Setenv("LEGO_CA_CERTIFICATES", "testdata/pebble.minica.pem")

	fake := route53test.New(t, map[string]string{"ZONEONE": "one.test", "ZONETWO": "two.test"})
	fake.Delay = time.Second
	fake.Publish = func(name string, values []string) {
		challtestsrv(t, "/clear-txt", map[string]string{"host": name})
		for _, v := range values {
			challtestsrv(t, "/set-txt", map[string]string{"host": name, "value": strings.Trim(v, `"`)})
		}
	}
	solver, err := dns.NewRoute53Solver(fake.Config(), []dns.Route53Zone{
		{Domain: "one.test", HostedZoneID: "ZONEONE"},
		{Domain: "two.test", HostedZoneID: "ZONETWO"},
	}, challtestsrvDNS)
	if err != nil {
		t.Fatal(err)
	}
	iss := acme.NewIssuer(solver, nil, &memAccounts{}, config.ACMEConfig{UserAgent: "cert-herder-pebble"})
	iss.Outgoing.CustomACME = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	return iss, fake
}

func TestIntegration_Pebble_ApexWildcardAndTwoZones(t *testing.T) {
	iss, fake := pebbleSetup(t)
	const apex = "_acme-challenge.one.test."
	fake.Set("ZONEONE", route53test.RecordSet{Name: apex, Type: "TXT", TTL: 60, Values: []string{`"from a crashed run"`}})
	challtestsrv(t, "/set-cname", map[string]string{"host": "_acme-challenge.alias.example.", "target": "_acme-challenge.alias.two.test."})

	names := []string{"one.test", "*.one.test", "www.two.test", "alias.example"}
	got, err := iss.Issue(t.Context(), dnsRequest(pebbleDirectory, names...))
	if err != nil {
		t.Fatal(err)
	}
	leaf := parseLeaf(t, got.CertificatePEM)
	assertCertSANsCoverDomains(t, leaf, names)
	if len(leaf.DNSNames) != len(names) || len(got.ChainPEM) == 0 || len(got.PrivateKeyPEM) == 0 {
		t.Errorf("names %v, chain %d bytes, key %d bytes", leaf.DNSNames, len(got.ChainPEM), len(got.PrivateKeyPEM))
	}
	if left := fake.TXT("ZONEONE", apex); !slices.Equal(left, []string{`"from a crashed run"`}) {
		t.Errorf("left in zone one: %v", left)
	}
	for _, name := range []string{"_acme-challenge.www.two.test.", "_acme-challenge.alias.two.test."} {
		if left := fake.TXT("ZONETWO", name); left != nil {
			t.Errorf("left at %s: %v", name, left)
		}
	}
}

func TestIntegration_Pebble_ConcurrentCertificatesForOneName(t *testing.T) {
	iss, fake := pebbleSetup(t)
	var wg sync.WaitGroup
	for _, names := range [][]string{{"*.shared.one.test"}, {"shared.one.test"}, {"shared.one.test", "www.two.test"}} {
		wg.Go(func() {
			if _, err := iss.Issue(t.Context(), dnsRequest(pebbleDirectory, names...)); err != nil {
				t.Errorf("%v: %v", names, err)
			}
		})
	}
	wg.Wait()
	if left := fake.TXT("ZONEONE", "_acme-challenge.shared.one.test."); left != nil {
		t.Errorf("left behind: %v", left)
	}
}

func TestIntegration_Pebble_CancelMidway(t *testing.T) {
	iss, fake := pebbleSetup(t)
	fake.Delay = time.Minute // stuck waiting for INSYNC
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	start := time.Now()
	_, err := iss.Issue(ctx, dnsRequest(pebbleDirectory, "cancel.one.test", "*.cancel.one.test"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("stopped %s after the start", d)
	}
	if !slices.Contains(fake.Calls(), "ChangeResourceRecordSets") {
		t.Error("cancelled before anything was written")
	}
	if left := fake.TXT("ZONEONE", "_acme-challenge.cancel.one.test."); left != nil {
		t.Errorf("left behind: %v", left)
	}
}

func TestIntegration_Pebble_RenewalInfo(t *testing.T) {
	iss, _ := pebbleSetup(t)
	req := dnsRequest(pebbleDirectory, "ari.one.test")
	first, err := iss.Issue(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	leaf := parseLeaf(t, first.CertificatePEM)
	w, err := iss.RenewalWindow(t.Context(), port.Directory{URL: pebbleDirectory}, first.CertificatePEM, first.ChainPEM)
	if err != nil || w == nil {
		t.Fatalf("got %+v %v", w, err)
	}
	if at := acme.RenewalMoment(*w, first.CertificatePEM); at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		t.Errorf("renew at %s, outside the certificate's lifetime", at)
	}
	// The second time, the CA refuses because the certificate has already been replaced.
	for range 2 {
		if _, err := iss.RenewReplacing(t.Context(), req, first.CertificatePEM); err != nil {
			t.Fatal(err)
		}
	}
}
