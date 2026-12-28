package importer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/certimport"
	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

type fixture struct {
	*testing.T
	st      *sqlstore.Store
	s       *Service
	caller  Caller
	hints   []uuid.UUID // from VersionStored
	hintErr error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db, err := sqlstore.Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	st := sqlstore.New(db, "sqlite")
	f := &fixture{T: t, st: st, caller: Caller{Principal: domain.Principal{TenantID: domain.DefaultTenant, Actor: "alice"}, Store: st.Tenant(domain.DefaultTenant)}}
	f.s = &Service{Audit: &audit.Logger{Repo: st}, Stored: func(_ context.Context, tenant domain.TenantID, id uuid.UUID) error {
		if tenant != domain.DefaultTenant {
			t.Errorf("hint for tenant %s", tenant)
		}
		f.hints = append(f.hints, id)
		return f.hintErr
	}}
	return f
}

func files(parts ...[]byte) []certimport.Input {
	return []certimport.Input{certimport.NewInput("dir/file.pem", slices.Concat(parts...))}
}

func (f *fixture) run(req Request) *Result {
	f.Helper()
	res, err := f.s.Import(f.Context(), f.caller, req)
	if err != nil {
		f.Fatal(err)
	}
	return res
}

func (f *fixture) certs() []domain.Certificate {
	f.Helper()
	list, err := f.caller.Store.ListCertificates(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	return list
}

// only returns the one item about a server or client certificate.
func (f *fixture) only(res *Result) Item {
	f.Helper()
	var found []Item
	for _, i := range res.Certificates {
		if i.Reason != ReasonCA {
			found = append(found, i)
		}
	}
	if len(found) != 1 {
		f.Fatalf("got %d items: %+v", len(found), found)
	}
	return found[0]
}

func (f *fixture) want(i Item, action Action, reason Reason) {
	f.Helper()
	if i.Action != action || i.Reason != reason {
		f.Errorf("%s: got %s %s (%s), want %s %s", i.Subject, i.Action, i.Reason, i.Message, action, reason)
	}
}

func invalid(err error) string {
	var e domain.InvalidError
	if !errors.As(err, &e) {
		return ""
	}
	return e.Error()
}

func TestImport(t *testing.T) {
	f := newFixture(t)
	root := certtest.CA(t, nil, "Root")
	ca := certtest.CA(t, root, "Issuing")
	shop := certtest.Server(t, ca, "shop.test", certtest.Names("www.shop.test"))
	req := Request{Files: files(shop.PEM(), ca.PEM(), root.PEM(), shop.KeyPEM(t)), KeyExposed: new(true), DryRun: true}

	res := f.run(req)
	f.want(f.only(res), Created, "")
	if len(res.Certificates) != 3 || res.Certificates[1].Action != Skipped || !res.DryRun || len(f.certs()) != 0 || len(f.hints) != 0 {
		t.Fatalf("dry run: %+v", res)
	}

	req.DryRun = false
	f.hintErr = errors.New("queue is down") // must not matter
	item := f.only(f.run(req))
	f.want(item, Created, "")
	list := f.certs()
	if len(list) != 1 {
		t.Fatalf("%+v", list)
	}
	c := list[0]
	if c.ID != *item.CertificateID || c.Name != "shop.test" || c.Source != domain.SourceImported || c.ProviderKind != domain.ProviderKindManual ||
		c.Status != domain.StatusIssued || !c.KeyExposed || !c.RenewalEnabled || !slices.Equal(c.Domains, []string{"shop.test", "www.shop.test"}) {
		t.Errorf("%+v", c)
	}
	v, err := f.caller.Store.GetLatestVersion(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := f.caller.Store.GetVersionKey(t.Context(), c.ID, v.ID)
	if err != nil || !bytes.Equal(key, shop.KeyPEM(t)) || !bytes.Equal(v.LeafPEM, shop.PEM()) || !bytes.Equal(v.ChainPEM, ca.PEM()) {
		t.Errorf("version %+v, %v", v, err)
	}
	if !slices.Equal(f.hints, []uuid.UUID{c.ID}) {
		t.Errorf("hints %v", f.hints)
	}
	events, err := f.st.ListRecent(t.Context(), domain.DefaultTenant, 10)
	if err != nil || len(events) != 1 || events[0].Action != domain.AuditCertImport || events[0].Actor != "alice" || events[0].Details["fingerprint"] != v.Fingerprint {
		t.Errorf("audit %+v %v", events, err)
	}

	again := f.only(f.run(req))
	f.want(again, Present, "")
	if *again.CertificateID != c.ID || len(f.certs()) != 1 || len(f.hints) != 1 {
		t.Errorf("second import: %+v", again)
	}

	// A renewed certificate becomes a new version. The old one, sent by itself, does not come back.
	next := certtest.Server(t, ca, "shop.test", certtest.Names("www.shop.test"), certtest.Valid(0, 100))
	req = Request{Files: files(next.PEM(), next.KeyPEM(t))}
	req.DryRun = true
	f.want(f.only(f.run(req)), NewVersion, "")
	req.DryRun = false
	item = f.only(f.run(req))
	f.want(item, NewVersion, "")
	if list = f.certs(); len(list) != 1 || list[0].KeyExposed || *item.CertificateID != c.ID || len(f.hints) != 2 {
		t.Errorf("%+v", list)
	}
	older := certtest.Server(t, ca, "shop.test", certtest.Names("www.shop.test"), certtest.Valid(-50, 40))
	item = f.only(f.run(Request{Files: files(older.PEM(), older.KeyPEM(t))}))
	f.want(item, Skipped, ReasonSuperseded)
	if item.CertificateID == nil || *item.CertificateID != c.ID {
		t.Errorf("%+v", item)
	}
}

func TestImport_skips(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	consumer := &domain.Consumer{Name: "team", NamePatterns: []string{"*.team.test"}}
	if err := f.caller.Store.CreateConsumer(ctx, consumer); err != nil {
		t.Fatal(err)
	}
	manualCert := &domain.Certificate{Name: "taken.test", ProviderKind: domain.ProviderKindManual, Domains: []string{"taken.test"}, Status: domain.StatusDraft}
	if err := f.caller.Store.CreateCertificate(ctx, manualCert); err != nil {
		t.Fatal(err)
	}
	one := func(c *certtest.Cert, change func(*Request)) Item {
		t.Helper()
		req := Request{Files: files(c.PEM(), c.KeyPEM(t))}
		if change != nil {
			change(&req)
		}
		dry := req
		dry.DryRun = true
		before := f.only(f.run(dry))
		after := f.only(f.run(req))
		if before.Action != after.Action || before.Reason != after.Reason || before.Message != after.Message {
			t.Errorf("the dry run said %s %s, but it was %s %s", before.Action, before.Reason, after.Action, after.Reason)
		}
		return after
	}
	forTeam := func(r *Request) { r.ConsumerID = &consumer.ID }

	f.want(one(certtest.Server(t, nil, "old.test", certtest.Valid(-100, -10)), nil), Skipped, ReasonExpired)
	f.want(one(certtest.Server(t, nil, "taken.test"), nil), Skipped, ReasonNameTaken)
	f.want(one(certtest.Server(t, nil, "other.test"), forTeam), Skipped, ReasonNotPermitted)
	f.want(one(certtest.Server(t, nil, "a.team.test", certtest.Change(func(c *x509.Certificate) { c.EmailAddresses = []string{"x@evil.test"} })), forTeam), Skipped, ReasonNotPermitted)
	f.want(one(certtest.Server(t, nil, "a.team.test"), forTeam), Created, "")
	f.want(one(certtest.Server(t, nil, "John Smith", certtest.Change(func(c *x509.Certificate) { c.DNSNames = nil })), nil), Skipped, ReasonUnsupportedNames)
	f.want(one(certtest.Server(t, nil, "a..b", certtest.Change(func(c *x509.Certificate) { c.DNSNames = []string{"dots.test"} })), nil), Skipped, ReasonInvalidName)
	spiffe := one(certtest.Server(t, nil, "svc.test", certtest.Change(func(c *x509.Certificate) {
		c.URIs = []*url.URL{{Scheme: "spiffe", Host: "x"}}
		c.IPAddresses = []net.IP{net.ParseIP("2001:db8::1")}
	})), nil)
	f.want(spiffe, Created, "")
	if !strings.Contains(spiffe.Message, "will not have them") {
		t.Errorf("message %q", spiffe.Message)
	}
	named := one(certtest.Server(t, nil, "taken.test"), func(r *Request) { r.Name = "taken-2" })
	f.want(named, Created, "")
	if named.Name != "taken-2" {
		t.Errorf("%+v", named)
	}

	// A certificate made by hand has the same names, but only imported ones get versions this way. With
	// two of those, it is not clear which one is meant.
	f.want(one(certtest.Server(t, nil, "taken.test", certtest.Valid(0, 200)), nil), NewVersion, "")
	twin := certtest.Server(t, nil, "taken.test", certtest.Valid(0, 200))
	twinCert := &domain.Certificate{Name: "taken-3", ProviderKind: domain.ProviderKindManual, Source: domain.SourceImported, Domains: []string{"taken.test"}, Status: domain.StatusIssued}
	if err := f.caller.Store.ImportCertificate(ctx, twinCert, &domain.CertificateVersion{LeafPEM: twin.PEM(), ProviderKind: domain.ProviderKindManual}); err != nil {
		t.Fatal(err)
	}
	f.want(one(certtest.Server(t, nil, "taken.test", certtest.Valid(0, 300)), nil), Skipped, ReasonAmbiguous)

	// Certificates without a key are stored for monitoring; the key can be added as a version.
	bare := certtest.Server(t, nil, "bare.test")
	item := f.only(f.run(Request{Files: files(bare.PEM()), KeyExposed: new(true)}))
	f.want(item, Created, "")
	item = one(bare, nil)
	f.want(item, Present, ReasonKeyNotStored)
	if !strings.Contains(item.Message, "upload it") {
		t.Errorf("message %q", item.Message)
	}
	for _, c := range f.certs() {
		if c.KeyExposed {
			t.Errorf("%s is marked as exposed", c.Name)
		}
	}
}

func TestImport_severalAtOnce(t *testing.T) {
	f := newFixture(t)
	a, b := certtest.Server(t, nil, "a.test"), certtest.Server(t, nil, "b.test")
	old := certtest.Server(t, nil, "a.test", certtest.Valid(-200, -100))
	req := Request{Files: files(a.PEM(), a.KeyPEM(t), b.PEM(), old.PEM(), b.KeyPEM(t))}
	req.Name = "x"
	if _, err := f.s.Import(t.Context(), f.caller, req); !strings.Contains(invalid(err), "only when importing one") {
		t.Errorf("one name for two: %v", err)
	}
	req.Name = ""
	got := map[Action]int{}
	for _, i := range f.run(req).Certificates {
		got[i.Action]++
	}
	if got[Created] != 2 || got[Skipped] != 1 || len(f.certs()) != 2 {
		t.Errorf("%+v", got)
	}
}

func TestImport_refusesEverything(t *testing.T) {
	f := newFixture(t)
	c := certtest.Server(t, nil, "a.test")
	unknown := uuid.New()
	for name, req := range map[string]Request{
		"consumer": {ConsumerID: &unknown}, "profile": {ProfileID: &unknown},
		"destination": {SetDestinations: func(*domain.Certificate) error { return port.ErrBadReference }},
	} {
		req.Files = files(c.PEM())
		if _, err := f.s.Import(t.Context(), f.caller, req); !errors.Is(err, port.ErrBadReference) {
			t.Errorf("%s: %v", name, err)
		}
	}
	req := Request{Files: files(bytes.Repeat(c.PEM(), 1001))}
	if _, err := f.s.Import(t.Context(), f.caller, req); !strings.Contains(invalid(err), "nothing was stored") {
		t.Errorf("truncated: %v", err)
	}
	req.DryRun = true
	if !f.run(req).Truncated {
		t.Error("the dry run does not say that it is incomplete")
	}
	req = Request{Files: make([]certimport.Input, 21)}
	if _, err := f.s.Import(t.Context(), f.caller, req); !strings.Contains(invalid(err), "at most 20") {
		t.Errorf("too many files: %v", err)
	}
	req = Request{Files: files(c.PEM()), Passwords: certimport.NewPasswords(strings.Split(strings.Repeat("x,", 64)+"y", ",")...)}
	if _, err := f.s.Import(t.Context(), f.caller, req); !strings.Contains(invalid(err), "65 passwords") {
		t.Errorf("too many passwords: %v", err)
	}
	req = Request{Files: files(c.PEM()), WithKey: []string{"x"}}
	if _, err := f.s.Import(t.Context(), f.caller, req); !strings.Contains(invalid(err), "dry run") {
		t.Errorf("with_key: %v", err)
	}
	if len(f.certs()) != 0 {
		t.Error("something was stored")
	}
}

// Another request can store something between the decision and the transaction.
type racingStore struct {
	port.TenantStore
	before func()
}

func (r *racingStore) ImportCertificate(ctx context.Context, c *domain.Certificate, v *domain.CertificateVersion) error {
	if before := r.before; before != nil {
		r.before = nil
		before()
	}
	return r.TenantStore.ImportCertificate(ctx, c, v)
}

func TestImport_race(t *testing.T) {
	f := newFixture(t)
	c := certtest.Server(t, nil, "a.test")
	req := Request{Files: files(c.PEM(), c.KeyPEM(t))}
	racing := f.caller
	racing.Store = &racingStore{f.caller.Store, func() { f.want(f.only(f.run(req)), Created, "") }}
	res, err := f.s.Import(t.Context(), racing, req)
	if err != nil {
		t.Fatal(err)
	}
	f.want(f.only(res), Present, "")
	if len(f.certs()) != 1 {
		t.Error("stored twice")
	}
}

func TestImport_pathTaken(t *testing.T) {
	f := newFixture(t)
	dest := &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Config: []byte("{}")}
	if err := f.caller.Store.CreateDestination(t.Context(), dest); err != nil {
		t.Fatal(err)
	}
	set := func(c *domain.Certificate) error {
		c.Destinations = []domain.CertificateDestination{{ID: dest.ID, Path: "same", Revision: dest.Revision}}
		return nil
	}
	for i, want := range []Action{Created, Skipped} {
		c := certtest.Server(t, nil, string(rune('a'+i))+".test")
		for _, dry := range []bool{true, false} {
			item := f.only(f.run(Request{Files: files(c.PEM()), SetDestinations: set, DryRun: dry}))
			if item.Action != want {
				t.Errorf("%d: %+v", i, item)
			}
		}
	}
}

func TestResultHasNoSecrets(t *testing.T) {
	f := newFixture(t)
	c := certtest.Server(t, nil, "a.test")
	orphan := certtest.Server(t, nil, "b.test")
	res := f.run(Request{Files: files(c.PEM(), c.KeyPEM(t), orphan.KeyPEM(t)), Passwords: certimport.NewPasswords("hunter2-hunter2")})
	text, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", strings.Split(string(c.KeyPEM(t)), "\n")[1], strings.Split(string(orphan.KeyPEM(t)), "\n")[1], "PRIVATE KEY"} {
		if strings.Contains(string(text), secret) {
			t.Errorf("the result contains %q", secret)
		}
	}
	if len(res.Keys) != 1 {
		t.Errorf("%s", text)
	}
}

func (f *fixture) manualCert(name string, domains ...string) *domain.Certificate {
	f.Helper()
	c := &domain.Certificate{Name: name, ProviderKind: domain.ProviderKindManual, Domains: domains, Status: domain.StatusDraft}
	if err := f.caller.Store.CreateCertificate(f.Context(), c); err != nil {
		f.Fatal(err)
	}
	return c
}

// upload reads the certificate again first, as the API does.
func (f *fixture) upload(c *domain.Certificate, up Upload) (*Uploaded, error) {
	f.Helper()
	fresh, err := f.caller.Store.GetCertificate(f.Context(), c.ID)
	if err != nil {
		f.Fatal(err)
	}
	*c = *fresh
	return f.s.Upload(f.Context(), f.caller, c, up)
}

func (f *fixture) key(v domain.CertificateVersion) string {
	f.Helper()
	key, err := f.caller.Store.GetVersionKey(f.Context(), v.CertificateID, v.ID)
	if err != nil {
		f.Fatal(err)
	}
	return string(key)
}

func TestUpload_withCSR(t *testing.T) {
	f := newFixture(t)
	c := f.manualCert("shop", "shop.test")
	if _, err := manual.New(f.caller.Store).GenerateCSR(t.Context(), c, "ec256"); err != nil {
		t.Fatal(err)
	}
	_, csrKey, err := f.caller.Store.GetCSRKey(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	ca := certtest.CA(t, nil, "CA")
	signed := certtest.Server(t, ca, "shop.test", certtest.WithKey(parseKey(t, csrKey)), certtest.Names("www.shop.test"))
	if _, err := f.upload(c, Upload{Certificate: certtest.Server(t, ca, "shop.test").PEM()}); !strings.Contains(invalid(err), "last CSR") {
		t.Errorf("another key: %v", err)
	}
	got, err := f.upload(c, Upload{Certificate: signed.PEM(), Chain: ca.PEM()})
	if err != nil {
		t.Fatal(err)
	}
	if got.Existing || got.Version.Sequence != 1 || f.key(got.Version) != string(csrKey) {
		t.Errorf("%+v", got)
	}
	stored, err := f.caller.Store.GetCertificate(t.Context(), c.ID)
	if err != nil || stored.Status != domain.StatusIssued || !slices.Equal(f.hints, []uuid.UUID{c.ID}) {
		t.Errorf("%+v %v, hints %v", stored, err, f.hints)
	}
	events, err := f.st.ListRecent(t.Context(), domain.DefaultTenant, 1)
	if err != nil || events[0].Action != domain.AuditManualUpload || events[0].Details["private_key_from"] != "csr" {
		t.Errorf("audit %+v %v", events, err)
	}
	again, err := f.upload(c, Upload{Certificate: signed.PEM()})
	if err != nil || !again.Existing || again.Version.ID != got.Version.ID || len(f.hints) != 1 {
		t.Errorf("again: %+v %v", again, err)
	}
}

func parseKey(t *testing.T, text []byte) crypto.Signer {
	t.Helper()
	b, _ := pem.Decode(text)
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key.(crypto.Signer)
}

func TestUpload_checks(t *testing.T) {
	f := newFixture(t)
	consumer := &domain.Consumer{Name: "team", NamePatterns: []string{"*.team.test"}}
	if err := f.caller.Store.CreateConsumer(t.Context(), consumer); err != nil {
		t.Fatal(err)
	}
	c := f.manualCert("a", "a.team.test", "10.0.0.1")
	c.ConsumerID = &consumer.ID
	c.Domains = []string{"a.team.test"}
	if err := f.caller.Store.UpdateCertificate(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	ca, otherCA := certtest.CA(t, nil, "CA"), certtest.CA(t, nil, "Other")
	good := certtest.Server(t, ca, "a.team.test")
	other := certtest.Server(t, ca, "a.team.test", certtest.Valid(-30, 60))
	expired := certtest.Server(t, ca, "a.team.test", certtest.Valid(-30, -1))
	future := certtest.Server(t, ca, "a.team.test", certtest.Valid(3, 60))
	wrongName := certtest.Server(t, ca, "b.team.test")
	extra := certtest.Server(t, ca, "a.team.test", certtest.Names("www.other.test"))
	wildcard := certtest.Server(t, ca, "*.team.test")
	up := func(c *certtest.Cert) Upload { return Upload{Certificate: c.PEM(), PrivateKey: c.KeyPEM(t)} }

	for name, tc := range map[string]struct {
		up   Upload
		want string
	}{
		"nothing":           {Upload{}, "must contain PEM"},
		"no PEM":            {Upload{Certificate: []byte("hello")}, "must contain PEM"},
		"two certificates":  {Upload{Certificate: append(good.PEM(), wrongName.PEM()...)}, "exactly one"},
		"only a CA":         {Upload{Certificate: ca.PEM()}, "exactly one"},
		"key does not fit":  {Upload{Certificate: good.PEM(), PrivateKey: other.KeyPEM(t)}, "does not belong"},
		"key is not one":    {Upload{Certificate: good.PEM(), PrivateKey: ca.PEM()}, "contains no private key"},
		"chain of other CA": {Upload{Certificate: good.PEM(), Chain: otherCA.PEM(), PrivateKey: good.KeyPEM(t)}, "chain does not belong"},
		"damaged":           {Upload{Certificate: good.PEM()[:200]}, "damaged"},
		"wrong name":        {up(wrongName), "not valid for a.team.test"},
		"forbidden name":    {up(extra), "not permitted"},
		"expired":           {up(expired), "has expired"},
		"not yet valid":     {up(future), "not valid yet"},
	} {
		if _, err := f.upload(c, tc.up); !strings.Contains(invalid(err), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	if len(f.hints) != 0 {
		t.Fatal("something was stored")
	}
	if _, err := f.upload(c, up(good)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.upload(c, up(other)); !strings.Contains(invalid(err), "older") {
		t.Errorf("older: %v", err)
	}
	keyless := certtest.Server(t, ca, "a.team.test", certtest.Valid(0, 100))
	if _, err := f.upload(c, Upload{Certificate: keyless.PEM()}); !strings.Contains(invalid(err), "no private key") {
		t.Errorf("without a key: %v", err)
	}
	forced := up(other)
	forced.Force = true
	got, err := f.upload(c, forced)
	if err != nil || got.Version.Sequence != 2 {
		t.Errorf("forced: %+v %v", got, err)
	}
	if got, err = f.upload(c, up(wildcard)); err != nil || got.Version.Sequence != 3 {
		t.Errorf("wildcard: %+v %v", got, err)
	}
	c.ProviderKind = domain.ProviderKindACME
	if _, err := f.s.Upload(t.Context(), f.caller, c, up(good)); !errors.Is(err, manual.ErrNotManual) {
		t.Errorf("ACME: %v", err)
	}
}

func TestUpload_exposedKeys(t *testing.T) {
	f := newFixture(t)
	first := certtest.Server(t, nil, "a.test")
	f.run(Request{Files: files(first.PEM()), KeyExposed: new(true)})
	c := f.certs()[0]
	exposed := func(want bool) {
		t.Helper()
		got, err := f.caller.Store.GetCertificate(t.Context(), c.ID)
		if err != nil || got.KeyExposed != want {
			t.Errorf("exposed %v, want %v; %v", got.KeyExposed, want, err)
		}
	}
	// The same certificate again, to add the key that was missing.
	got, err := f.upload(&c, Upload{Certificate: first.PEM(), PrivateKey: first.KeyPEM(t), KeyExposed: new(true)})
	if err != nil || got.Existing || got.Version.Sequence != 2 || !got.Version.HasPrivateKey {
		t.Fatalf("%+v %v", got, err)
	}
	exposed(true)
	// Renewed for the same key, which is found and stays exposed.
	renewed := certtest.Server(t, nil, "a.test", certtest.WithKey(first.Key), certtest.Valid(0, 100))
	if got, err = f.upload(&c, Upload{Certificate: renewed.PEM()}); err != nil || f.key(got.Version) != string(first.KeyPEM(t)) {
		t.Fatalf("%+v %v", got, err)
	}
	exposed(true)
	fresh := certtest.Server(t, nil, "a.test", certtest.Valid(0, 110))
	if _, err = f.upload(&c, Upload{Certificate: fresh.PEM(), PrivateKey: fresh.KeyPEM(t)}); err != nil {
		t.Fatal(err)
	}
	exposed(false)
}

func TestCovered(t *testing.T) {
	names := []string{"*.a.test", "b.test", "2001:db8::1"}
	for d, want := range map[string]bool{
		"x.a.test": true, "X.A.test": true, "*.a.test": true, "a.test": false, "x.y.a.test": false, "*.b.test": false,
		"b.test": true, "2001:0DB8:0::1": true, "2001:db8::2": false,
	} {
		if covered(d, names) != want {
			t.Errorf("%s: want %v", d, want)
		}
	}
}

// from makes the certificate of a CA with this organisation.
func from(t *testing.T, ca, org string) *certtest.Cert {
	t.Helper()
	return certtest.CA(t, nil, ca, certtest.Change(func(c *x509.Certificate) { c.Subject.Organization = []string{org} }))
}

func TestImport_otherIssuer(t *testing.T) {
	f := newFixture(t)
	r10, e5 := from(t, "R10", "Let's Encrypt"), from(t, "E5", "Let's Encrypt")
	first := certtest.Server(t, r10, "shop.test", certtest.Valid(-10, 80))
	f.want(f.only(f.run(Request{Files: files(first.PEM(), first.KeyPEM(t))})), Created, "")
	for name, issuer := range map[string]*certtest.Cert{
		"self-signed": nil, "staging": from(t, "(STAGING) R10", "Let's Encrypt"), "another CA": from(t, "R10", "Other"),
	} {
		c := certtest.Server(t, issuer, "shop.test")
		for _, dry := range []bool{true, false} {
			item := f.only(f.run(Request{Files: files(c.PEM(), c.KeyPEM(t)), DryRun: dry}))
			if item.Action != Skipped || item.Reason != ReasonAmbiguous || !strings.Contains(item.Message, "another CA") {
				t.Errorf("%s: %+v", name, item)
			}
		}
	}
	c := f.certs()[0]
	if v, err := f.caller.Store.ListVersions(t.Context(), c.ID); err != nil || len(v) != 1 || len(f.certs()) != 1 {
		t.Errorf("versions %+v, %v", v, err)
	}
	next := certtest.Server(t, e5, "shop.test")
	f.want(f.only(f.run(Request{Files: files(next.PEM(), next.KeyPEM(t))})), NewVersion, "")

	// Together in the files, the one from a CA wins over the self-signed one.
	real, fake := certtest.Server(t, r10, "new.test"), certtest.Server(t, nil, "new.test", certtest.Valid(0, 3000))
	for _, i := range f.run(Request{Files: files(fake.PEM(), fake.KeyPEM(t), real.PEM(), real.KeyPEM(t))}).Certificates {
		if i.ChainStatus == certimport.ChainSelfSigned {
			f.want(i, Skipped, ReasonAmbiguous)
		} else {
			f.want(i, Created, "")
		}
	}
}

func TestImport_withoutTheKey(t *testing.T) {
	f := newFixture(t)
	old := certtest.Server(t, nil, "a.test", certtest.Valid(-90, -1))
	stored := &domain.Certificate{Name: "a", ProviderKind: domain.ProviderKindManual, Source: domain.SourceImported, Domains: []string{"a.test"}, Status: domain.StatusIssued}
	v := &domain.CertificateVersion{LeafPEM: old.PEM(), PrivateKeyPEM: old.KeyPEM(t), ProviderKind: domain.ProviderKindManual, NotBefore: old.NotBefore, NotAfter: old.NotAfter}
	if err := f.caller.Store.ImportCertificate(t.Context(), stored, v); err != nil {
		t.Fatal(err)
	}
	// Not even an expired version loses its key to one that has none.
	next := certtest.Server(t, nil, "a.test")
	if item := f.only(f.run(Request{Files: files(next.PEM()), DryRun: true})); item.Action == NewVersion {
		t.Errorf("%+v", item)
	}
	// A dry run can say that there is a key instead of sending it.
	item := f.only(f.run(Request{Files: files(next.PEM()), DryRun: true, WithKey: []string{certimportFingerprint(next)}}))
	f.want(item, NewVersion, "")
	if !item.HasKey || slices.ContainsFunc(item.Findings, func(f certimport.Finding) bool { return f.Code == certimport.CodeNoKey }) {
		t.Errorf("%+v", item)
	}
}

func certimportFingerprint(c *certtest.Cert) string {
	fingerprint, _ := domain.LeafIdentity(c.PEM())
	return fingerprint
}

func TestImport_keyAddedLater(t *testing.T) {
	f := newFixture(t)
	c := certtest.Server(t, nil, "a.test")
	f.run(Request{Files: files(c.PEM())})
	full := Request{Files: files(c.PEM(), c.KeyPEM(t))}
	f.want(f.only(f.run(full)), Present, ReasonKeyNotStored)
	stored := f.certs()[0]
	if _, err := f.upload(&stored, Upload{Certificate: c.PEM(), PrivateKey: c.KeyPEM(t)}); err != nil {
		t.Fatal(err)
	}
	f.want(f.only(f.run(full)), Present, "")
}

func TestExposed_oldKeyComesBack(t *testing.T) {
	f := newFixture(t)
	a := certtest.Server(t, nil, "a.test", certtest.Valid(-20, 60))
	f.run(Request{Files: files(a.PEM(), a.KeyPEM(t)), KeyExposed: new(true)})
	c := f.certs()[0]
	upload := func(cert *certtest.Cert, said *bool, want bool) {
		t.Helper()
		if _, err := f.upload(&c, Upload{Certificate: cert.PEM(), PrivateKey: cert.KeyPEM(t), KeyExposed: said, Force: true}); err != nil {
			t.Fatal(err)
		}
		if got := f.certs()[0].KeyExposed; got != want {
			t.Errorf("exposed: %v, want %v", got, want)
		}
	}
	// A renewal here with a new key removes the mark, and so does an upload with one.
	renewed := certtest.Server(t, nil, "a.test", certtest.Valid(-10, 80))
	v := &domain.CertificateVersion{CertificateID: c.ID, LeafPEM: renewed.PEM(), PrivateKeyPEM: renewed.KeyPEM(t), ProviderKind: domain.ProviderKindManual, NewKey: true}
	if err := f.caller.Store.InsertCertificateVersion(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	if f.certs()[0].KeyExposed {
		t.Fatal("the new key is marked as exposed")
	}
	upload(renewed, nil, false)
	upload(a, nil, true)
	upload(renewed, new(false), false)
	upload(a, new(false), false)
	upload(a, nil, false) // the current version, as the caller marked it
	upload(renewed, new(true), true)

	// The same in an import.
	back := certtest.Server(t, nil, "a.test", certtest.WithKey(a.Key), certtest.Valid(0, 90))
	f.want(f.only(f.run(Request{Files: files(back.PEM(), back.KeyPEM(t))})), NewVersion, "")
	if !f.certs()[0].KeyExposed {
		t.Error("the import lost the mark")
	}
}

func TestUpload_files(t *testing.T) {
	f := newFixture(t)
	c := f.manualCert("files", "files.test")
	ca := certtest.CA(t, certtest.CA(t, nil, "Root"), "CA")
	leaf := certtest.Server(t, ca, "files.test")
	parts := Upload{Files: []certimport.Input{
		certimport.NewInput("cert.der", leaf.Raw), certimport.NewInput("ca.pem", ca.PEM()), certimport.NewInput("key.pem", leaf.KeyPEM(t)),
	}}
	got, err := f.upload(c, parts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Version.LeafPEM, leaf.PEM()) || !bytes.Equal(got.Version.ChainPEM, ca.PEM()) || !strings.Contains(f.key(got.Version), "PRIVATE KEY") {
		t.Errorf("%+v", got.Version)
	}
	if _, err := f.upload(c, Upload{Files: files([]byte("nothing"))}); invalid(err) == "" {
		t.Errorf("a file without a certificate: %v", err)
	}
}

func TestRevoked(t *testing.T) {
	f := newFixture(t)
	a := certtest.Server(t, nil, "a.test", certtest.Valid(-20, 60))
	f.run(Request{Files: files(a.PEM(), a.KeyPEM(t))})
	c := f.certs()[0]
	fingerprint, _ := domain.LeafIdentity(a.PEM())
	if err := f.caller.Store.MarkVersionRevoked(t.Context(), fingerprint, domain.RevokedKeyCompromise, time.Now()); err != nil {
		t.Fatal(err)
	}
	// An import finds the certificate by its names. That alone does not end the revocation, but an upload does.
	next := certtest.Server(t, nil, "a.test", certtest.WithKey(a.Key), certtest.Valid(-10, 80))
	item := f.only(f.run(Request{Files: files(next.PEM(), next.KeyPEM(t))}))
	f.want(item, Skipped, ReasonAmbiguous)
	if !strings.Contains(item.Message, "is revoked") || f.certs()[0].Status != domain.StatusRevoked {
		t.Errorf("%+v", item)
	}
	if _, err := f.upload(&c, Upload{Certificate: next.PEM(), PrivateKey: next.KeyPEM(t), KeyExposed: new(false)}); err != nil {
		t.Fatal(err)
	}
	if c := f.certs()[0]; c.Status != domain.StatusIssued || !c.KeyExposed {
		t.Errorf("%s, exposed %v", c.Status, c.KeyExposed)
	}
}
