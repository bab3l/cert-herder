package acmesvc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme/acmetest"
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
		"issuer of another kind": func(f *orderFixture, c *domain.Certificate) string {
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

// A CA whose certificates are always due must not cause an order at every poll. An explicit request is
// not limited.
func TestService_RenewACMEIfDue_minimumAge(t *testing.T) {
	const day = 24 * time.Hour
	f := newOrderFixture(t)
	f.svc.Stored = nil
	start := f.svc.now()
	lead := int((90*day - 30*time.Minute).Seconds())
	f.edit(func(c *domain.Certificate) { c.RenewalLeadSeconds = &lead })
	f.must(f.svc.IssueACME(t.Context(), domain.DefaultTenant, f.id))
	poll := func(age time.Duration, orders int) {
		t.Helper()
		f.svc.Clock = fixedClock{t: start.Add(age)}
		f.must(f.svc.RenewACMEIfDue(t.Context(), domain.DefaultTenant, f.id, 30*day))
		if len(f.log.orders) != orders {
			t.Errorf("after %s: %d orders, want %d", age, len(f.log.orders), orders)
		}
	}
	poll(time.Hour, 1)
	poll(23*time.Hour, 1)
	f.must(f.svc.RenewACME(t.Context(), domain.DefaultTenant, f.id))
	poll(24*time.Hour, 2) // counted from the newest version
	poll(47*time.Hour, 3)
}

func TestService_unusableAnswerIsNotStored(t *testing.T) {
	now := time.Now().UTC()
	good, key, _ := testECCertPEM(t, now)
	_, otherKey, _ := testECCertPEM(t, now)
	early, earlyKey, _ := testECCertPEM(t, now.Add(2*time.Hour))
	expired, expiredKey, _ := testECCertPEM(t, now.Add(-91*24*time.Hour))
	skewed, skewedKey, _ := testECCertPEM(t, now.Add(50*time.Minute))
	for name, tc := range map[string]struct {
		cert, key []byte
		names     []string
		want      string // empty if it is fine
	}{
		"good":            {good, key, nil, ""},
		"clock behind":    {skewed, skewedKey, nil, ""},
		"another key":     {good, otherKey, nil, "private key"},
		"no certificate":  {[]byte("junk"), key, nil, "not usable"},
		"name missing":    {good, key, []string{"acmesvc.test", "www.acmesvc.test"}, "www.acmesvc.test"},
		"not valid yet":   {early, earlyKey, nil, "check the clock"},
		"already expired": {expired, expiredKey, nil, "check the clock"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOrderFixture(t)
			f.svc.Clock = fixedClock{t: now}
			f.must(f.svc.IssueACME(t.Context(), domain.DefaultTenant, f.id))
			before := f.latest()
			if tc.names != nil {
				f.edit(func(c *domain.Certificate) { c.Domains = tc.names })
			}
			f.log.issued = &port.IssuedCertificate{CertificatePEM: tc.cert, PrivateKeyPEM: tc.key}
			err := f.svc.RenewACME(t.Context(), domain.DefaultTenant, f.id)
			c, kept := f.cert(), f.latest().ID == before.ID
			if tc.want == "" {
				if err != nil || kept {
					t.Errorf("got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "BEGIN") {
				t.Errorf("got %v", err)
			}
			if !kept || c.Status != domain.StatusFailed || c.RenewalFailures != 1 {
				t.Errorf("replaced: %v, status %s, %d failures", !kept, c.Status, c.RenewalFailures)
			}
		})
	}
}

func TestCheckIssued_names(t *testing.T) {
	ca := acmetest.New(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	issued := &port.IssuedCertificate{
		CertificatePEM: ca.Sign([]string{"*.a.test", "xn--mnchen-3ya.test"}, &key.PublicKey), PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}),
	}
	if _, err := checkIssued(issued, []string{"*.a.test", "münchen.test"}, domain.UsageServer, time.Now()); err != nil {
		t.Errorf("got %v", err)
	}
	if _, err := checkIssued(issued, []string{"*.a.test", "a.test"}, domain.UsageServer, time.Now()); err == nil {
		t.Error("the missing apex was not noticed")
	}
}

func TestCheckIssued_usage(t *testing.T) {
	server, client, code := x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning
	for _, tc := range []struct {
		has   []x509.ExtKeyUsage
		usage domain.Usage
		want  string
	}{
		{nil, domain.UsageBoth, ""},
		{[]x509.ExtKeyUsage{x509.ExtKeyUsageAny}, domain.UsageBoth, ""},
		{[]x509.ExtKeyUsage{server, client}, domain.UsageBoth, ""},
		{[]x509.ExtKeyUsage{server}, domain.UsageServer, ""},
		{[]x509.ExtKeyUsage{client}, domain.UsageClient, ""},
		{[]x509.ExtKeyUsage{server}, domain.UsageClient, "TLS client"},
		{[]x509.ExtKeyUsage{server}, domain.UsageBoth, "TLS client"},
		{[]x509.ExtKeyUsage{client, code}, domain.UsageServer, "TLS server"},
	} {
		c := certtest.Server(t, nil, "a.test", certtest.Change(func(c *x509.Certificate) { c.ExtKeyUsage = tc.has }))
		_, err := checkIssued(&port.IssuedCertificate{CertificatePEM: c.PEM(), PrivateKeyPEM: c.KeyPEM(t)}, []string{"a.test"}, tc.usage, time.Now())
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v for %s: got %v", tc.has, tc.usage, err)
		}
	}
	ca := certtest.CA(t, nil, "a.test", certtest.Names("a.test"))
	if _, err := checkIssued(&port.IssuedCertificate{CertificatePEM: ca.PEM(), PrivateKeyPEM: ca.KeyPEM(t)}, []string{"a.test"}, domain.UsageServer, time.Now()); err == nil {
		t.Error("a CA certificate was accepted")
	}
}

func TestService_internalIssuer(t *testing.T) {
	f := newOrderFixture(t)
	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerBuiltin, Config: []byte(`{}`)}
	f.must(f.st.CreateIssuer(t.Context(), issuer))
	lifetime := 86400 // the CA below gives a day
	profile := &domain.Profile{Name: "p", Usage: domain.UsageClient, NamePatterns: []string{"**"}, KeyType: "ec384", LifetimeSeconds: &lifetime}
	f.must(f.st.CreateProfile(t.Context(), profile))
	f.edit(func(c *domain.Certificate) {
		c.ProviderKind, c.ACMEProvider, c.IssuerID, c.ProfileID = domain.ProviderKindInternal, "", &issuer.ID, &profile.ID
	})
	c := certtest.Server(t, nil, "acmesvc.test", certtest.Valid(0, 1), certtest.Change(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }))
	f.log.issued = &port.IssuedCertificate{CertificatePEM: c.PEM(), PrivateKeyPEM: c.KeyPEM(t)}
	j, err := f.svc.Enqueue(t.Context(), domain.DefaultTenant, f.id, domain.JobCertIssue)
	f.must(err)
	f.must(f.svc.JobHandlers(time.Hour)[j.Kind](t.Context(), j))
	if o := f.log.orders[0]; o.Issuer == nil || o.Usage != domain.UsageClient || o.Lifetime != 24*time.Hour || o.KeyType != "ec384" {
		t.Errorf("order %+v", o)
	}
	if v := f.latest(); v.ProviderKind != domain.ProviderKindInternal || v.ACMEProvider != "" || v.CustomACMEURL != "" {
		t.Errorf("the version claims to be from ACME: %+v", v)
	}
	// It is valid for a day, so a renewal is due after two thirds of it.
	start := f.svc.now()
	f.svc.Clock = fixedClock{t: start.Add(7 * time.Hour)}
	f.must(f.svc.RenewACMEIfDue(t.Context(), domain.DefaultTenant, f.id, 30*24*time.Hour))
	if len(f.log.orders) != 1 {
		t.Error("renewed too early")
	}
	f.svc.Clock = fixedClock{t: start.Add(17 * time.Hour)}
	f.must(f.svc.RenewACMEIfDue(t.Context(), domain.DefaultTenant, f.id, 30*24*time.Hour))
	if len(f.log.orders) != 2 {
		t.Error("not renewed in time")
	}
}

// The process dies right after the version is stored.
func TestService_crashAfterStoring(t *testing.T) {
	f := newOrderFixture(t)
	f.svc.Stored = func(context.Context, domain.TenantID, uuid.UUID) error {
		if c := f.cert(); c.Status != domain.StatusIssued {
			t.Errorf("a crash now would leave the status %s", c.Status)
		}
		return nil
	}
	f.must(f.svc.IssueACME(t.Context(), domain.DefaultTenant, f.id))
}

// A certificate about to expire is tried again sooner than the usual backoff.
func TestService_retryDelayFollowsExpiry(t *testing.T) {
	f := newOrderFixture(t)
	now := f.svc.now()
	f.must(f.st.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{CertificateID: f.id, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(time.Hour)}))
	f.log.err = errors.New("CA down")
	for range 4 {
		if err := f.svc.RenewACME(t.Context(), domain.DefaultTenant, f.id); err == nil {
			t.Fatal("expected a failure")
		}
	}
	if next := f.cert().RenewalNextAttemptAt; next == nil || next.Sub(now) > 16*time.Minute {
		t.Errorf("an hour before expiry, the next attempt is at %v, now %v", next, now)
	}
}

func (f *orderFixture) revoke(reason domain.RevocationReason) {
	f.Helper()
	f.must(f.st.MarkVersionRevoked(f.Context(), f.latest().Fingerprint, reason, f.svc.now()))
	if s := f.cert().Status; s != domain.StatusRevoked {
		f.Fatalf("status %s", s)
	}
}

func (f *orderFixture) refused(err error) {
	f.Helper()
	var invalid domain.InvalidError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "revoked") {
		f.Errorf("got %v, want an invalid error about the revocation", err)
	}
}

// Nothing that happens by itself replaces a revoked certificate.
func TestService_revokedStaysRevoked(t *testing.T) {
	f := newOrderFixture(t)
	ctx, tenant := t.Context(), domain.DefaultTenant
	f.must(f.svc.IssueACME(ctx, tenant, f.id))
	first := f.latest().ID
	queued, err := f.svc.Enqueue(ctx, tenant, f.id, domain.JobCertRenew)
	f.must(err)
	f.revoke(domain.RevokedSuperseded)
	if list, err := f.st.ListJobs(ctx, f.id); err != nil || len(list) != 0 {
		t.Errorf("still waiting: %+v %v", list, err)
	}

	// A worker that took the job just before, or decided from an old list.
	f.refused(f.svc.JobHandlers(time.Hour)[queued.Kind](ctx, queued))
	f.must(f.svc.RenewACMEIfDue(ctx, tenant, f.id, 10*365*24*time.Hour))
	f.refused(f.svc.RenewLater(ctx, tenant, f.id, f.svc.now()))
	_, err = f.svc.Enqueue(ctx, tenant, f.id, domain.JobCertRenew)
	f.refused(err)
	if len(f.log.orders) != 1 || f.latest().ID != first || f.cert().Status != domain.StatusRevoked {
		t.Errorf("%d orders, status %s", len(f.log.orders), f.cert().Status)
	}

	// A person can end it, by issuing or replacing.
	for _, start := range []func() (*domain.Job, error){
		func() (*domain.Job, error) { return f.svc.Enqueue(ctx, tenant, f.id, domain.JobCertIssue) },
		func() (*domain.Job, error) { return f.svc.Replace(ctx, tenant, f.id) },
	} {
		before := f.latest().ID
		j, err := start()
		f.must(err)
		if s := f.cert().Status; s != domain.StatusPending {
			t.Errorf("status %s", s)
		}
		f.must(f.svc.JobHandlers(time.Hour)[j.Kind](ctx, j))
		if f.latest().ID == before || f.cert().Status != domain.StatusIssued {
			t.Errorf("not issued again: %s", f.cert().Status)
		}
		f.revoke(domain.RevokedSuperseded)
	}
}

// What a CA signs while the certificate is revoked reaches nobody.
func TestService_revokedDuringARenewal(t *testing.T) {
	f := newOrderFixture(t)
	ctx, tenant := t.Context(), domain.DefaultTenant
	f.must(f.svc.IssueACME(ctx, tenant, f.id))
	first, told := f.latest().ID, len(f.told)
	j, err := f.svc.Enqueue(ctx, tenant, f.id, domain.JobCertRenew)
	f.must(err)
	claimed, err := f.st.ClaimJob(ctx, port.JobClaim{LockedBy: "w", Now: time.Now().Add(time.Second), Until: time.Now().Add(time.Hour)})
	if err != nil || claimed == nil || claimed.ID != j.ID {
		t.Fatal(claimed, err)
	}
	f.svc.Issuer = func(ctx context.Context, o Order) (port.Issuer, error) {
		f.revoke(domain.RevokedSuperseded)
		// Not even a request for a replacement keeps it, as that would need a new order.
		if _, err := f.svc.Replace(ctx, tenant, f.id); !errors.Is(err, ErrInProgress) {
			t.Errorf("replaced meanwhile: %v", err)
		}
		return f.log.build(ctx, o)
	}
	f.refused(f.svc.JobHandlers(time.Hour)[j.Kind](ctx, j))
	if f.latest().ID != first || len(f.told) != told || f.cert().Status != domain.StatusRevoked {
		t.Errorf("status %s, told %d times", f.cert().Status, len(f.told)-told)
	}
}

func TestService_compromisedKeyIsNotUsedAgain(t *testing.T) {
	f := newOrderFixture(t)
	ctx, tenant := t.Context(), domain.DefaultTenant
	profile := &domain.Profile{Name: "p", NamePatterns: []string{"**"}, KeyType: "ec256", ReuseKey: true}
	f.must(f.st.CreateProfile(ctx, profile))
	f.edit(func(c *domain.Certificate) { c.ProfileID = &profile.ID })
	f.must(f.svc.IssueACME(ctx, tenant, f.id))
	f.revoke(domain.RevokedKeyCompromise)
	if !f.cert().KeyExposed {
		t.Error("the key is not marked as exposed")
	}
	_, err := f.svc.Replace(ctx, tenant, f.id)
	f.must(err)
	f.edit(func(c *domain.Certificate) { c.KeyExposed = false }) // the record of the key counts more
	// The CA answers with the same key again.
	if err := f.svc.RenewACME(ctx, tenant, f.id); !errors.Is(err, port.ErrCompromisedKey) {
		t.Errorf("stored a certificate for a key that others have: %v", err)
	}
	if o := f.log.orders[len(f.log.orders)-1]; o.Key != nil {
		t.Error("ordered with the old key")
	}
}

// A certificate for names that were changed meanwhile is not stored, and the next attempt orders the new ones.
func TestService_namesChangedDuringARenewal(t *testing.T) {
	f := newOrderFixture(t)
	ctx, tenant := t.Context(), domain.DefaultTenant
	f.must(f.svc.IssueACME(ctx, tenant, f.id))
	first, told, names := f.latest().ID, len(f.told), f.cert().Domains
	f.svc.Issuer = func(ctx context.Context, o Order) (port.Issuer, error) {
		f.edit(func(c *domain.Certificate) { c.Domains = append([]string{"new.test"}, names...) })
		return f.log.build(ctx, o)
	}
	err := f.svc.RenewACME(ctx, tenant, f.id)
	var final domain.InvalidError
	if !errors.Is(err, port.ErrChanged) || errors.As(err, &final) {
		t.Errorf("got %v, want an error after which the job is tried again", err)
	}
	if f.latest().ID != first || len(f.told) != told {
		t.Error("stored a version for the old names")
	}
	f.svc.Issuer = f.log.build
	_ = f.svc.RenewACME(ctx, tenant, f.id)
	if o := f.log.orders[len(f.log.orders)-1]; o.Certificate.Domains[0] != "new.test" {
		t.Errorf("ordered %v", o.Certificate.Domains)
	}
}
