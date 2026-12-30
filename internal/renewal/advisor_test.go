package renewal

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bab3l/cert-herder/internal/clock"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme"
	sqlstore "github.com/bab3l/cert-herder/internal/store/sql"
)

// fakeAdvice answers as told by the directory URL. One that contains "dead" never answers.
type fakeAdvice struct {
	mu     sync.Mutex
	asked  map[string][]time.Duration // directory and leaf to when, since the start
	start  time.Time
	window *port.RenewalWindow
	errs   map[string]error // by directory
	custom map[string]bool  // by leaf
}

func (f *fakeAdvice) RenewalWindow(ctx context.Context, d port.Directory, leaf, _ []byte) (*port.RenewalWindow, error) {
	dir := d.URL
	f.mu.Lock()
	f.custom[string(leaf)] = d.Custom
	f.asked[dir+" "+string(leaf)] = append(f.asked[dir+" "+string(leaf)], time.Since(f.start))
	f.mu.Unlock()
	if strings.Contains(dir, "dead") {
		<-ctx.Done()
		return nil, &acme.RenewalInfoError{Err: ctx.Err(), RetryAt: time.Now().Add(6 * time.Hour)}
	}
	if err := f.errs[dir]; err != nil {
		return nil, err
	}
	return f.window, nil
}

type advisorFixture struct {
	*testing.T
	st  *sqlstore.Store
	ca  *fakeAdvice
	adv *Advisor
}

func newAdvisorFixture(t *testing.T) *advisorFixture {
	now := time.Now()
	st := testStore(t)
	ca := &fakeAdvice{asked: map[string][]time.Duration{}, start: now, errs: map[string]error{}, custom: map[string]bool{}, window: &port.RenewalWindow{
		Start: now.Add(50 * 24 * time.Hour), End: now.Add(52 * 24 * time.Hour), CheckAgainAt: now.Add(6 * time.Hour).Truncate(time.Millisecond),
	}}
	return &advisorFixture{t, st, ca, &Advisor{Repo: st, Store: st, CA: ca, Interval: 5 * time.Minute, Clock: clock.Real{}}}
}

func (f *advisorFixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

// add stores a certificate with a version whose leaf is its name, ordered from the directory dir.
func (f *advisorFixture) add(tenant domain.TenantID, name, dir string, change func(*domain.Certificate, *domain.CertificateVersion)) *domain.CertificateVersion {
	f.Helper()
	c := &domain.Certificate{
		Name: name, ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMECustom, CustomACMEURL: "https://now.test", Domains: []string{"x.test"},
		Status: domain.StatusIssued, RenewalEnabled: true,
	}
	v := &domain.CertificateVersion{
		NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour), LeafPEM: []byte(name),
		ACMEProvider: domain.ACMECustom, CustomACMEURL: dir,
	}
	if change != nil {
		change(c, v)
	}
	st := f.st.Tenant(tenant)
	f.must(st.CreateCertificate(f.Context(), c))
	v.CertificateID = c.ID
	f.must(st.InsertCertificateVersion(f.Context(), v))
	return v
}

func (f *advisorFixture) stored(tenant domain.TenantID, v *domain.CertificateVersion) *domain.CertificateVersion {
	f.Helper()
	got, err := f.st.Tenant(tenant).GetVersion(f.Context(), v.CertificateID, v.ID)
	f.must(err)
	return got
}

func near(got *time.Time, want time.Time) bool {
	return got != nil && got.Sub(want).Abs() < time.Second
}

func TestAdvisor_storesAdvice(t *testing.T) {
	f := newAdvisorFixture(t)
	const tenant = domain.DefaultTenant
	st, now := f.st.Tenant(tenant), time.Now()
	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerACME, Config: []byte(`{"directory_url":"https://issuer.test"}`)}
	f.must(st.CreateIssuer(t.Context(), issuer))
	unknown := func(_ *domain.Certificate, v *domain.CertificateVersion) { v.ACMEProvider, v.CustomACMEURL = "", "" }

	fresh := f.add(tenant, "fresh", "https://then.test", nil)
	f.add(tenant, "imported", "", unknown)
	f.add(tenant, "imported-issuer", "", func(c *domain.Certificate, v *domain.CertificateVersion) {
		unknown(c, v)
		c.IssuerID, c.ACMEProvider, c.CustomACMEURL = &issuer.ID, "", ""
	})
	f.add(tenant, "disabled", "https://then.test", func(c *domain.Certificate, _ *domain.CertificateVersion) { c.RenewalEnabled = false })
	f.add(tenant, "expired", "https://then.test", func(_ *domain.Certificate, v *domain.CertificateVersion) { v.NotAfter = now.Add(-time.Hour) })

	failing, junk := f.add(tenant, "failing", "https://failing.test", nil), f.add(tenant, "junk", "https://junk.test", nil)
	retry := now.Add(3 * time.Hour)
	f.ca.errs["https://failing.test"] = &acme.RenewalInfoError{Err: errors.New("503"), RetryAt: retry}
	f.ca.errs["https://junk.test"] = errors.New("no authority key identifier")
	earlier, past := now.Add(40*24*time.Hour), now.Add(-time.Minute)
	f.must(st.SetVersionRenewAfter(t.Context(), failing.ID, &earlier, &past))

	for range 2 { // the second time nothing is due
		f.adv.round(t.Context())
	}
	for _, key := range []string{
		"https://then.test fresh", "https://now.test imported", "https://issuer.test imported-issuer", "https://failing.test failing", "https://junk.test junk",
	} {
		if len(f.ca.asked[key]) != 1 {
			t.Errorf("%s: asked %d times", key, len(f.ca.asked[key]))
		}
	}
	if len(f.ca.asked) != 5 {
		t.Errorf("asked %v", f.ca.asked)
	}
	if v := f.stored(tenant, fresh); !near(v.RenewAfter, acme.RenewalMoment(*f.ca.window, []byte("fresh"))) || !near(v.RenewCheckAt, f.ca.window.CheckAgainAt) {
		t.Errorf("fresh: renew after %v, check at %v", v.RenewAfter, v.RenewCheckAt)
	}
	if v := f.stored(tenant, failing); !near(v.RenewAfter, earlier) || !near(v.RenewCheckAt, retry) {
		t.Errorf("failing: renew after %v, check at %v", v.RenewAfter, v.RenewCheckAt)
	}
	if v := f.stored(tenant, junk); v.RenewAfter != nil || !near(v.RenewCheckAt, junk.NotAfter) {
		t.Errorf("junk: renew after %v, check at %v", v.RenewAfter, v.RenewCheckAt)
	}

	// The CA stops giving advice.
	f.ca.window = nil
	f.must(st.SetVersionRenewAfter(t.Context(), fresh.ID, &earlier, &past))
	f.adv.round(t.Context())
	if v := f.stored(tenant, fresh); v.RenewAfter != nil || !near(v.RenewCheckAt, time.Now().Add(noAdviceInterval)) {
		t.Errorf("no advice: renew after %v, check at %v", v.RenewAfter, v.RenewCheckAt)
	}
}

// Only a directory that no administrator has chosen is limited to public addresses.
func TestAdvisor_customDirectory(t *testing.T) {
	f := newAdvisorFixture(t)
	const tenant = domain.DefaultTenant
	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerACME, Config: []byte(`{"directory_url":"https://issuer.test"}`)}
	f.must(f.st.Tenant(tenant).CreateIssuer(t.Context(), issuer))
	other := &domain.Tenant{Name: "other"}
	f.must(f.st.CreateTenant(t.Context(), other))

	f.add(tenant, "custom", "https://own.test", nil)
	f.add(tenant, "same-as-issuer", "https://issuer.test", nil)
	f.add(other.ID, "issuer-of-another-tenant", "https://issuer.test", nil)
	f.add(tenant, "issuer-had-it-once", "https://former.test", func(_ *domain.Certificate, v *domain.CertificateVersion) { v.IssuerID = &issuer.ID })
	f.add(tenant, "built-in", "", func(_ *domain.Certificate, v *domain.CertificateVersion) { v.ACMEProvider = domain.ACMELetsEncrypt })
	f.add(tenant, "imported", "", func(_ *domain.Certificate, v *domain.CertificateVersion) { v.ACMEProvider = "" })
	f.adv.round(t.Context())
	want := map[string]bool{
		"custom": true, "same-as-issuer": false, "issuer-of-another-tenant": true, "issuer-had-it-once": false, "built-in": false, "imported": true,
	}
	if !maps.Equal(f.ca.custom, want) {
		t.Errorf("got %v", f.ca.custom)
	}
}

func TestAdvisor_deadCA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAdvisorFixture(t)
		other := &domain.Tenant{Name: "other"}
		f.must(f.st.CreateTenant(t.Context(), other))
		const perCA = 10
		for ca := range 2 * casPerTenant {
			for i := range perCA {
				f.add(domain.DefaultTenant, fmt.Sprintf("dead-%d-%d", ca, i), fmt.Sprintf("https://dead-%d.test", ca), nil)
			}
		}
		f.add(other.ID, "same-dead", "https://dead-0.test", nil)
		alive := f.add(other.ID, "alive", "https://alive.test", nil)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); f.adv.Run(ctx) }()
		time.Sleep(time.Second)
		if v := f.stored(other.ID, alive); v.RenewAfter == nil {
			t.Error("a CA that answers had to wait for a dead one")
		}
		// A version issued meanwhile is asked about without waiting for the next tick.
		late := f.add(other.ID, "late", "https://alive.test", nil)
		f.adv.Wake()
		time.Sleep(roundTimeout + time.Second)
		if v := f.stored(other.ID, late); v.RenewAfter == nil {
			t.Error("a round went on for too long")
		}
		time.Sleep(3 * time.Hour)
		cancel()
		<-done
		f.ca.mu.Lock()
		defer f.ca.mu.Unlock()
		if want := 2*casPerTenant*perCA + 3; len(f.ca.asked) != want {
			t.Errorf("asked about %d versions, want %d", len(f.ca.asked), want)
		}
		for key, at := range f.ca.asked {
			if len(at) > 2 {
				t.Errorf("%s: asked %d times within hours: %v", key, len(at), at)
			}
		}
	})
}

func TestAdvisor_order(t *testing.T) {
	now := time.Now()
	row := func(id string, waited time.Duration) domain.RenewalCandidate {
		r := domain.RenewalCandidate{VersionURL: id}
		if waited != 0 {
			at := now.Add(-waited)
			r.RenewCheckAt = &at
		}
		return r
	}
	var got []string
	for _, r := range longestWaiting([]domain.RenewalCandidate{row("short", time.Minute), row("long", time.Hour), row("new", 0), row("middle", 30*time.Minute)}) {
		got = append(got, r.VersionURL)
	}
	if want := []string{"new", "long", "middle", "short"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// What a dead CA leaves unasked in one round comes first in the next.
func TestAdvisor_asksInOrderAndSkipsSunset(t *testing.T) {
	f := newAdvisorFixture(t)
	const tenant, dir = domain.DefaultTenant, "https://ca.test"
	var asked []string
	f.adv.CA = adviceFunc(func(leaf string) { asked = append(asked, leaf) })
	for name, waited := range map[string]time.Duration{"a": time.Minute, "b": time.Hour, "c": 2 * time.Hour, "d": 2 * time.Minute} {
		v, at := f.add(tenant, name, dir, nil), time.Now().Add(-waited)
		f.must(f.st.Tenant(tenant).SetVersionRenewAfter(t.Context(), v.ID, nil, &at))
	}
	for name, sunset := range map[string]time.Duration{"over": -time.Minute, "new": time.Hour} {
		at := time.Now().Add(sunset)
		f.add(tenant, name, dir, func(c *domain.Certificate, _ *domain.CertificateVersion) { c.SunsetAt = &at })
	}
	f.adv.round(t.Context())
	if want := []string{"new", "c", "b", "d", "a"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
}

type adviceFunc func(leaf string)

func (f adviceFunc) RenewalWindow(_ context.Context, _ port.Directory, leaf, _ []byte) (*port.RenewalWindow, error) {
	f(string(leaf))
	return nil, nil
}

func TestAdvisor_internalCertificates(t *testing.T) {
	f := newAdvisorFixture(t)
	const tenant = domain.DefaultTenant
	issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerBuiltin, Config: []byte(`{}`)}
	f.must(f.st.Tenant(tenant).CreateIssuer(t.Context(), issuer))
	internal := func(kind domain.ProviderKind) func(*domain.Certificate, *domain.CertificateVersion) {
		return func(c *domain.Certificate, v *domain.CertificateVersion) {
			c.ProviderKind, c.ACMEProvider, c.CustomACMEURL, c.IssuerID = domain.ProviderKindInternal, "", "", &issuer.ID
			v.ProviderKind, v.ACMEProvider, v.CustomACMEURL = kind, "", ""
		}
	}
	f.add(tenant, "ours", "", internal(domain.ProviderKindInternal))
	f.add(tenant, "imported", "", internal(domain.ProviderKindManual))
	f.add(tenant, "moved-to-acme", "", func(_ *domain.Certificate, v *domain.CertificateVersion) {
		v.ProviderKind, v.ACMEProvider, v.CustomACMEURL = domain.ProviderKindInternal, "", ""
	})
	f.add(tenant, "moved-from-acme", "https://then.test", func(c *domain.Certificate, _ *domain.CertificateVersion) {
		c.ProviderKind, c.IssuerID = domain.ProviderKindInternal, &issuer.ID
	})
	f.adv.round(t.Context())
	if len(f.ca.asked) != 1 || f.ca.asked["https://then.test moved-from-acme"] == nil {
		t.Errorf("asked %v", f.ca.asked)
	}
}
