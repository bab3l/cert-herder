package acmesvc

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
)

// orderLog is an issuer that records what it was asked for.
type orderLog struct {
	issued   *port.IssuedCertificate
	orders   []Order
	replaced []string
	err      error // from building the issuer
}

func (l *orderLog) build(_ context.Context, o Order) (port.Issuer, error) {
	l.orders = append(l.orders, o)
	return l, l.err
}

func (l *orderLog) Issue(context.Context, *domain.Certificate) (*port.IssuedCertificate, error) {
	l.replaced = append(l.replaced, "")
	return l.issued, nil
}

func (l *orderLog) RenewReplacing(_ context.Context, _ *domain.Certificate, leafPEM []byte) (*port.IssuedCertificate, error) {
	l.replaced = append(l.replaced, string(leafPEM))
	return l.issued, nil
}

type orderFixture struct {
	*testing.T
	st   testStore
	id   uuid.UUID
	log  *orderLog
	svc  *Service
	told []uuid.UUID
}

func newOrderFixture(t *testing.T) *orderFixture {
	now := time.Now().UTC()
	f := &orderFixture{T: t, log: &orderLog{}}
	f.st, f.id, f.log.issued = lockingFixture(t, now)
	f.log.issued.DirectoryURL = "https://ca.test/dir"
	f.svc = &Service{Store: f.st, Clock: fixedClock{t: now}, Issuer: f.log.build, Stored: func(ctx context.Context, tenant domain.TenantID, id uuid.UUID) error {
		if v, err := f.st.Tenant(tenant).GetLatestVersion(ctx, id); err != nil || v == nil {
			t.Errorf("told of a version that is not stored: %v", err)
		}
		f.told = append(f.told, id)
		return errors.New("queue full")
	}}
	return f
}

func (f *orderFixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f *orderFixture) cert() *domain.Certificate {
	f.Helper()
	c, err := f.st.GetCertificate(f.Context(), f.id)
	f.must(err)
	return c
}

func (f *orderFixture) edit(change func(*domain.Certificate)) {
	f.Helper()
	c := f.cert()
	change(c)
	f.must(f.st.UpdateCertificate(f.Context(), c))
}

func (f *orderFixture) latest() *domain.CertificateVersion {
	f.Helper()
	v, err := f.st.GetLatestVersion(f.Context(), f.id)
	f.must(err)
	return v
}

func TestService_keys(t *testing.T) {
	f := newOrderFixture(t)
	profile := &domain.Profile{Name: "p", Usage: domain.UsageBoth, NamePatterns: []string{"**"}, KeyType: "rsa2048", ReuseKey: true}
	f.must(f.st.CreateProfile(t.Context(), profile))
	f.edit(func(c *domain.Certificate) { c.ProfileID, c.KeyExposed = &profile.ID, true })
	for i, tc := range []struct {
		do      func(context.Context, domain.TenantID, uuid.UUID) error
		exposed bool
		reused  bool
		clears  bool
	}{
		{f.svc.RenewACME, true, false, true}, // nothing to use again
		{f.svc.RenewACME, false, true, false},
		{f.svc.RenewACME, true, false, true},
		{f.svc.IssueACME, false, false, false},
	} {
		f.edit(func(c *domain.Certificate) { c.KeyExposed = tc.exposed })
		f.must(tc.do(t.Context(), domain.DefaultTenant, f.id))
		o := f.log.orders[i]
		if o.KeyType != "rsa2048" || (o.Key != nil) != tc.reused || tc.reused && string(o.Key) != string(f.log.issued.PrivateKeyPEM) {
			t.Errorf("order %d: type %s, key used again: %v", i, o.KeyType, o.Key != nil)
		}
		if f.cert().KeyExposed {
			t.Errorf("order %d: still marked as exposed", i)
		}
	}
	leaf := string(f.log.issued.CertificatePEM)
	if want := []string{"", leaf, leaf, ""}; !slices.Equal(f.log.replaced, want) {
		t.Errorf("replaced %q", f.log.replaced)
	}
	if len(f.told) != 4 {
		t.Errorf("told of %d versions", len(f.told))
	}
}

func TestService_exposedWhileUsingTheKeyAgain(t *testing.T) {
	f := newOrderFixture(t)
	profile := &domain.Profile{Name: "p", NamePatterns: []string{"**"}, KeyType: "ec256", ReuseKey: true}
	f.must(f.st.CreateProfile(t.Context(), profile))
	f.edit(func(c *domain.Certificate) { c.ProfileID = &profile.ID })
	f.must(f.svc.IssueACME(t.Context(), domain.DefaultTenant, f.id))
	f.svc.Issuer = func(context.Context, Order) (port.Issuer, error) {
		f.edit(func(c *domain.Certificate) { c.KeyExposed = true })
		return f.log, nil
	}
	f.must(f.svc.RenewACME(t.Context(), domain.DefaultTenant, f.id))
	if !f.cert().KeyExposed {
		t.Error("the mark was lost although the key is the same")
	}
}

func TestService_configuredIssuer(t *testing.T) {
	f := newOrderFixture(t)
	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerACME, Config: []byte(`{}`), Secrets: domain.Secrets{domain.SecretEABHMAC: "hmac"}}
	f.must(f.st.CreateIssuer(t.Context(), issuer))
	f.edit(func(c *domain.Certificate) { c.IssuerID, c.ACMEProvider = &issuer.ID, "" })
	j, err := f.svc.Enqueue(t.Context(), domain.DefaultTenant, f.id, domain.JobCertIssue)
	f.must(err)
	run := f.svc.JobHandlers(time.Hour)
	f.must(run[j.Kind](t.Context(), j))
	if o := f.log.orders[0]; o.Issuer == nil || o.Issuer.Secrets[domain.SecretEABHMAC] != "hmac" {
		t.Errorf("order %+v", o)
	}
	if v := f.latest(); v.ACMEProvider != domain.ACMECustom || v.CustomACMEURL != "https://ca.test/dir" {
		t.Errorf("the version does not say where it came from: %q %q", v.ACMEProvider, v.CustomACMEURL)
	}
	// As after a crash: the work is done, but nobody was told.
	f.told = nil
	f.must(run[j.Kind](t.Context(), j))
	if len(f.log.orders) != 1 || len(f.told) != 1 {
		t.Errorf("%d orders, told %d times", len(f.log.orders), len(f.told))
	}
}

func TestService_refusesBeforeOrdering(t *testing.T) {
	for name, setup := range map[string]func(*orderFixture, *domain.Certificate) string{
		"client profile": func(f *orderFixture, c *domain.Certificate) string {
			p := &domain.Profile{Name: "mtls", Usage: domain.UsageClient, NamePatterns: []string{"**"}, KeyType: "ec256"}
			f.must(f.st.CreateProfile(f.Context(), p))
			c.ProfileID = &p.ID
			return "client certificates"
		},
		"issuer that is not built yet": func(f *orderFixture, c *domain.Certificate) string {
			i := &domain.Issuer{Name: "ca", Type: domain.IssuerVaultPKI, Config: []byte(`{}`)}
			f.must(f.st.CreateIssuer(f.Context(), i))
			c.IssuerID = &i.ID
			return "vault_pki"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, want := newOrderFixture(t), ""
			f.edit(func(c *domain.Certificate) { want = setup(f, c) })
			err := f.svc.JobHandlers(time.Hour)[domain.JobCertRenew](t.Context(), &domain.Job{TenantID: domain.DefaultTenant, SubjectID: f.id})
			if err == nil || reflect.TypeOf(err) != reflect.TypeOf(jobs.Permanent(err)) || !strings.Contains(err.Error(), want) {
				t.Errorf("got %v", err)
			}
			if c := f.cert(); len(f.log.orders) != 0 || c.Status != domain.StatusFailed || c.RenewalStartedAt != nil {
				t.Errorf("%d orders, status %s, lock %v", len(f.log.orders), c.Status, c.RenewalStartedAt)
			}
		})
	}
}

func TestService_noIssuer_countsAsFailure(t *testing.T) {
	f := newOrderFixture(t)
	f.log.err = errors.New("no zone")
	if err := f.svc.IssueACME(t.Context(), domain.DefaultTenant, f.id); !errors.Is(err, f.log.err) {
		t.Fatalf("got %v", err)
	}
	if c := f.cert(); c.RenewalFailures != 1 || c.Status != domain.StatusFailed || c.RenewalNextAttemptAt == nil {
		t.Errorf("got %+v", c)
	}
}

// The advice and the profile's lead are looked up again under the lock. The certificate was imported and
// then given an issuer.
func TestService_RenewACMEIfDue_adviceAndProfile(t *testing.T) {
	const day = 24 * time.Hour
	for name, tc := range map[string]struct {
		advised     time.Duration // from now; zero for no advice
		profileLead time.Duration
		want        int
	}{
		"not due":        {0, 0, 0},
		"CA says now":    {-time.Hour, 0, 1},
		"CA says later":  {day, 0, 0},
		"profile's lead": {day, 60 * day, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOrderFixture(t)
			ctx, now := t.Context(), f.svc.now()
			issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerACME, Config: []byte(`{}`)}
			f.must(f.st.CreateIssuer(ctx, issuer))
			profile := &domain.Profile{Name: "p", NamePatterns: []string{"**"}, KeyType: "ec256"}
			if tc.profileLead > 0 {
				seconds := int(tc.profileLead.Seconds())
				profile.RenewalLeadSeconds = &seconds
			}
			f.must(f.st.CreateProfile(ctx, profile))
			cert := &domain.Certificate{
				Name: "imported", ProviderKind: domain.ProviderKindACME, IssuerID: &issuer.ID, ProfileID: &profile.ID, Source: domain.SourceImported,
				Domains: []string{"acmesvc.test"}, Status: domain.StatusIssued, RenewalEnabled: true,
			}
			f.must(f.st.CreateCertificate(ctx, cert))
			v := &domain.CertificateVersion{CertificateID: cert.ID, NotBefore: now.Add(-40 * day), NotAfter: now.Add(50 * day), LeafPEM: []byte("old")}
			f.must(f.st.InsertCertificateVersion(ctx, v))
			if tc.advised != 0 {
				at := now.Add(tc.advised)
				f.must(f.st.SetVersionRenewAfter(ctx, v.ID, &at, &at))
			}
			f.must(f.svc.RenewACMEIfDue(ctx, domain.DefaultTenant, cert.ID, 30*day))
			if len(f.log.orders) != tc.want {
				t.Errorf("%d orders, want %d", len(f.log.orders), tc.want)
			}
			if tc.want == 1 && f.log.replaced[0] != "old" {
				t.Errorf("replaced %q", f.log.replaced)
			}
		})
	}
}
