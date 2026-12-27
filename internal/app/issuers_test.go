package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/dns/route53test"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
)

// The CA account and address in the environment are those of whoever runs this installation. A configured issuer
// has only its own.
func TestIssuers_accounts(t *testing.T) {
	_, st, cleanup := testAppDeps(t)
	defer cleanup()
	const env, own = "https://env.test/dir", "https://own.test/dir"
	b := newIssuers(config.ACMEConfig{ContactEmail: "env@a.test", EABByDirectory: map[string]config.EABCredentials{env: {Kid: "env"}, own: {Kid: "env"}}}, st)
	configured := &domain.Issuer{Type: domain.IssuerACME, Config: []byte(`{"directory_url":"` + own + `","contact_email":"own@a.test","eab_key_id":"own"}`), Secrets: domain.Secrets{domain.SecretEABHMAC: "s"}}
	plain := &domain.Issuer{Type: domain.IssuerACME, Config: []byte(`{"directory_url":"` + own + `"}`)}
	for name, tc := range map[string]struct {
		tenant   domain.TenantID
		issuer   *domain.Issuer
		kids     map[string]string
		dir, who string
	}{
		"default tenant":     {domain.DefaultTenant, nil, map[string]string{env: "env", own: "env"}, "", "env@a.test"},
		"other tenant":       {"other", nil, nil, "", ""},
		"configured":         {"other", configured, map[string]string{own: "own"}, own, "own@a.test"},
		"configured, no EAB": {domain.DefaultTenant, plain, nil, own, ""},
	} {
		cert := &domain.Certificate{TenantID: tc.tenant, ChallengeType: domain.ChallengeHTTP01}
		got, err := b.build(t.Context(), acmesvc.Order{Certificate: cert, Issuer: tc.issuer, KeyType: "ec384", Key: []byte("k")})
		if err != nil {
			t.Fatal(err)
		}
		iss := got.(*acme.Issuer)
		if iss.Directory != tc.dir || iss.Email != tc.who || len(iss.EABByDir) != len(tc.kids) || iss.KeyType != "ec384" || string(iss.Key) != "k" {
			t.Errorf("%s: got %+v", name, iss)
		}
		for dir, kid := range tc.kids {
			if iss.EABByDir[dir].Kid != kid {
				t.Errorf("%s: %s has account %q", name, dir, iss.EABByDir[dir].Kid)
			}
		}
	}
}

func TestIssuers_zones(t *testing.T) {
	_, st, cleanup := testAppDeps(t)
	defer cleanup()
	b := newIssuers(config.ACMEConfig{}, st)
	loads, fail := 0, errors.New("no AWS")
	b.aws = func(context.Context) (aws.Config, error) { loads++; return aws.Config{}, fail }
	order := func(ch domain.ChallengeType) error {
		_, err := b.build(t.Context(), acmesvc.Order{Certificate: &domain.Certificate{ID: uuid.New(), TenantID: domain.DefaultTenant, ChallengeType: ch}})
		return err
	}
	if err := order(domain.ChallengeHTTP01); err != nil || loads != 0 {
		t.Errorf("http-01 needs AWS: %v", err)
	}
	if err := order(domain.ChallengeDNS01); err == nil || !strings.Contains(err.Error(), "needs a DNS zone") || loads != 0 {
		t.Errorf("no zones: %v", err)
	}
	if err := st.Tenant(domain.DefaultTenant).CreateDNSZone(t.Context(), &domain.DNSZone{Provider: domain.ZoneRoute53, Domain: "a.test", HostedZoneID: "Z1"}); err != nil {
		t.Fatal(err)
	}
	if err := order(""); !errors.Is(err, fail) {
		t.Errorf("got %v", err)
	}
	fail = nil
	if err := order(domain.ChallengeDNS01); err != nil {
		t.Errorf("got %v", err)
	}
}

// Loading must be tried again after a failure, such as a file that is not mounted yet.
func TestAWSOnce(t *testing.T) {
	load := awsOnce()
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_PROFILE", "missing")
	if _, err := load(t.Context()); err == nil {
		t.Fatal("a missing profile was accepted")
	}
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_REGION", "eu-west-1")
	for range 2 {
		cfg, err := load(t.Context())
		if err != nil || cfg.Region != "eu-west-1" {
			t.Fatalf("got %q %v", cfg.Region, err)
		}
		t.Setenv("AWS_REGION", "eu-west-2")
	}
}

func TestIssuers_assumesTheZonesRole(t *testing.T) {
	_, st, cleanup := testAppDeps(t)
	defer cleanup()
	r53 := route53test.New(t, map[string]string{"Z1": "a.test"})
	b := newIssuers(config.ACMEConfig{}, st)
	b.aws = func(context.Context) (aws.Config, error) { return r53.Config(), nil }
	store := st.Tenant(domain.DefaultTenant)
	zone := &domain.DNSZone{Provider: domain.ZoneRoute53, Domain: "a.test", HostedZoneID: "Z1", RoleARN: "arn:aws:iam::123456789012:role/dns"}
	if err := store.CreateDNSZone(t.Context(), zone); err != nil {
		t.Fatal(err)
	}
	solver, err := b.solver(t.Context(), store)
	if err != nil {
		t.Fatal(err)
	}
	cleanUp, err := solver.Present(t.Context(), []port.DNS01Record{{FQDN: "_acme-challenge.a.test.", Value: "v"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	if keys := r53.AccessKeys(); !slices.Contains(keys, "ASSUMED") {
		t.Errorf("used the keys %v", keys)
	}
}
