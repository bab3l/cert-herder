package ca

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

type testClock struct{ t time.Time }

func (c *testClock) Now() time.Time { return c.t }

type fixture struct {
	*testing.T
	svc    *Service
	store  port.TenantStore
	issuer *domain.Issuer
	clock  *testClock
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db, err := sqlstore.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "ca.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	st := sqlstore.New(db, "sqlite")
	f := &fixture{T: t, clock: &testClock{time.Now().UTC().Truncate(time.Second)}, store: st.Tenant(domain.DefaultTenant)}
	f.svc = &Service{Stores: st, CRLs: st, PublicURL: "https://ca.example.test", Clock: f.clock}
	f.issuer = f.newIssuer("ca")
	return f
}

func (f *fixture) newIssuer(name string) *domain.Issuer {
	f.Helper()
	i := &domain.Issuer{Name: name, Type: domain.IssuerBuiltin, Config: []byte("{}")}
	f.must(f.store.CreateIssuer(f.Context(), i))
	return i
}

func (f *fixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) invalid(err error, text string) {
	f.Helper()
	var invalid domain.InvalidError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), text) {
		f.Errorf("got %v, want an invalid error with %q", err, text)
	}
}

func (f *fixture) generate(g Generated) *domain.Authority {
	f.Helper()
	if g.Subject.CommonName == "" {
		g.Subject.CommonName = "CA " + uuid.NewString()[:8]
	}
	a, err := f.svc.Generate(f.Context(), f.store, f.issuer, g)
	f.must(err)
	return a
}

func (f *fixture) active(g Generated) *domain.Authority {
	f.Helper()
	a := f.generate(g)
	f.must(f.svc.Activate(f.Context(), f.store, a))
	return a
}

func (f *fixture) signer() port.Signer {
	f.Helper()
	s, err := f.svc.Signer(f.Context(), f.store, f.issuer)
	f.must(err)
	return s
}

type leaf struct {
	*x509.Certificate
	key, pem, chain []byte
}

func (f *fixture) sign(usage domain.Usage, lifetime time.Duration, names ...string) (*leaf, error) {
	f.Helper()
	csr, key, err := crypto.GenerateCSR(&domain.Certificate{Domains: []string{"evil.test"}}, "ec256")
	f.must(err)
	got, err := f.signer().Sign(f.Context(), port.SignRequest{CSR: csr, CertificateID: uuid.New(), Names: names, Usage: usage, Lifetime: lifetime})
	if err != nil {
		return nil, err
	}
	certs, err := parseCertificates(got.CertificatePEM)
	f.must(err)
	return &leaf{certs[0], key, got.CertificatePEM, got.ChainPEM}, nil
}

func (f *fixture) mustSign(usage domain.Usage, names ...string) *leaf {
	f.Helper()
	l, err := f.sign(usage, 0, names...)
	f.must(err)
	return l
}

func (f *fixture) bundle() []*x509.Certificate {
	f.Helper()
	b, err := f.signer().TrustBundle(f.Context())
	f.must(err)
	certs, err := parseCertificates(b)
	f.must(err)
	return certs
}

func (f *fixture) crl(id uuid.UUID) *x509.RevocationList {
	f.Helper()
	a, err := f.store.GetAuthority(f.Context(), id)
	f.must(err)
	der, err := f.svc.CRLs.GetCRL(f.Context(), a.CRLID)
	f.must(err)
	crl, err := x509.ParseRevocationList(der)
	f.must(err)
	p, err := parse(a)
	f.must(err)
	f.must(crl.CheckSignatureFrom(p.cert))
	return crl
}

func (f *fixture) onCRL(id uuid.UUID, l *x509.Certificate) bool {
	f.Helper()
	return slices.ContainsFunc(f.crl(id).RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(l.SerialNumber) == 0 })
}

func TestSign_whatTheCertificateSays(t *testing.T) {
	f := newFixture(t)
	if _, err := f.sign(domain.UsageServer, 0, "a.test"); err == nil || !strings.Contains(err.Error(), "no active CA") {
		t.Errorf("got %v", err)
	}
	a := f.active(Generated{Subject: Subject{CommonName: "Test CA", Organization: "Org", Country: "AU"}})
	l := f.mustSign(domain.UsageBoth, "a.test", "*.b.test", "10.0.0.1")
	p, err := parse(a)
	f.must(err)
	if l.Subject.String() != "CN=a.test" || !slices.Equal(l.DNSNames, []string{"a.test", "*.b.test"}) || len(l.IPAddresses) != 1 || l.IsCA || !l.BasicConstraintsValid {
		t.Errorf("%s %v %v", l.Subject, l.DNSNames, l.IPAddresses)
	}
	if !slices.Equal(l.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) || l.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("usage %v %v", l.ExtKeyUsage, l.KeyUsage)
	}
	if !l.NotBefore.Equal(f.clock.t.Add(-backdate)) || !l.NotAfter.Equal(f.clock.t.Add(DefaultLifetime)) || l.SerialNumber.BitLen() < 64 {
		t.Errorf("%s to %s, serial %s", l.NotBefore, l.NotAfter, l.SerialNumber)
	}
	if want := []string{"https://ca.example.test/crl/" + a.CRLID + ".crl"}; !slices.Equal(l.CRLDistributionPoints, want) {
		t.Errorf("CRL at %v", l.CRLDistributionPoints)
	}
	root := p.root()
	if root.MaxPathLen != 1 || p.cert.MaxPathLen != 0 || !p.cert.MaxPathLenZero || root.Subject.CommonName != "Test CA Root" || p.cert.Subject.String() != "CN=Test CA,O=Org,C=AU" {
		t.Errorf("root %s %d, CA %s %d", root.Subject, root.MaxPathLen, p.cert.Subject, p.cert.MaxPathLen)
	}
	if chain, err := parseCertificates(l.chain); err != nil || len(chain) != 1 || !chain[0].Equal(p.cert) {
		t.Errorf("chain %v %v", chain, err)
	}
	if b := f.bundle(); len(b) != 1 || !b[0].Equal(root) {
		t.Errorf("bundle %v", b)
	}

	long := strings.Repeat("a", 60) + ".test"
	if l := f.mustSign(domain.UsageServer, long, "b.test"); l.Subject.String() != "" || !slices.Contains(l.DNSNames, long) {
		t.Errorf("long name: subject %q", l.Subject)
	}
	records, err := f.store.ListIssued(t.Context(), f.issuer.ID, f.clock.t)
	f.must(err)
	i := slices.IndexFunc(records, func(r domain.IssuedCertificate) bool { return r.Serial == l.SerialNumber.Text(16) })
	if i < 0 || records[i].AuthorityID != a.ID || records[i].CertificateID == nil || !slices.Equal(records[i].Names, []string{"a.test", "*.b.test", "10.0.0.1"}) {
		t.Errorf("records %+v", records)
	}

	// Without an address that others can reach, there is none in the certificate.
	f.svc.PublicURL = "http://127.0.0.1:8080"
	if l := f.mustSign(domain.UsageClient, "a.test"); len(l.CRLDistributionPoints) != 0 || !slices.Equal(l.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("%v %v", l.CRLDistributionPoints, l.ExtKeyUsage)
	}
	f.issuer.Config = []byte(`{"crl_base_url":"http://crl.test/x/"}`)
	if l := f.mustSign(domain.UsageServer, "a.test"); !slices.Equal(l.CRLDistributionPoints, []string{"http://crl.test/x/crl/" + a.CRLID + ".crl"}) {
		t.Errorf("%v", l.CRLDistributionPoints)
	}
}

// losingStore fails to record what was signed.
type losingStore struct {
	port.TenantStore
	err   error
	times int
}

func (s *losingStore) RecordIssued(ctx context.Context, i *domain.IssuedCertificate) error {
	if s.times > 0 {
		s.times--
		return s.err
	}
	return s.TenantStore.RecordIssued(ctx, i)
}

func TestSign_nothingWithoutARecord(t *testing.T) {
	f := newFixture(t)
	f.active(Generated{})
	lost := errors.New("connection lost")
	f.store = &losingStore{f.store, lost, 1}
	if l, err := f.sign(domain.UsageServer, 0, "a.test"); !errors.Is(err, lost) || l != nil {
		t.Errorf("got %v %v", l, err)
	}
	// Another CA was activated in between.
	f.store = &losingStore{f.store, port.ErrChanged, 1}
	f.mustSign(domain.UsageServer, "a.test")
	f.store = &losingStore{f.store, port.ErrChanged, 100}
	if _, err := f.sign(domain.UsageServer, 0, "a.test"); !errors.Is(err, port.ErrChanged) {
		t.Errorf("got %v", err)
	}
}

func TestSign_limits(t *testing.T) {
	f := newFixture(t)
	f.active(Generated{PermittedDNSNames: []string{"corp.test"}, ClientOnly: true})
	f.mustSign(domain.UsageClient, "corp.test", "a.b.corp.test")
	for _, names := range [][]string{{"other.test"}, {"a.corp.test", "corp.test.evil.test"}, {"10.1.1.1"}, {"fd00::1"}, {"xcorp.test"}} {
		_, err := f.sign(domain.UsageClient, 0, names...)
		f.invalid(err, "limited to other names")
	}
	for _, u := range []domain.Usage{domain.UsageServer, domain.UsageBoth} {
		_, err := f.sign(u, 0, "a.corp.test")
		f.invalid(err, "usage")
	}
	list, err := f.svc.List(t.Context(), f.store, f.issuer)
	f.must(err)
	if !list[0].ClientOnly || !slices.Equal(list[0].PermittedDNSNames, []string{"corp.test"}) {
		t.Errorf("%+v", list[0])
	}

	csr, _, err := crypto.GenerateCSR(&domain.Certificate{Domains: []string{"a.test"}}, "")
	f.must(err)
	b, _ := pem.Decode(csr)
	b.Bytes[len(b.Bytes)-1] ^= 1
	for _, bad := range [][]byte{nil, []byte("x"), pem.EncodeToMemory(b), append(slices.Clone(csr), csr...)} {
		if _, err := f.signer().Sign(t.Context(), port.SignRequest{CSR: bad, Names: []string{"a.corp.test"}, Usage: domain.UsageClient}); err == nil {
			t.Errorf("signed %q", bad)
		}
	}
}

func TestSign_neverBeyondTheCA(t *testing.T) {
	f := newFixture(t)
	const day = 24 * time.Hour
	f.active(Generated{Lifetime: 90 * day})
	at := func(age time.Duration) (*leaf, error) {
		f.clock.t = f.clock.t.Add(age)
		defer func() { f.clock.t = f.clock.t.Add(-age) }()
		return f.sign(domain.UsageServer, 30*day, "a.test")
	}
	end := f.clock.t.Add(90 * day)
	if l, err := at(50 * day); err != nil || l.NotAfter.Equal(end) {
		t.Errorf("%v %v", l, err)
	}
	if l, err := at(75 * day); err != nil || !l.NotAfter.Equal(end) {
		t.Errorf("%v %v", l, err)
	}
	_, err := at(81 * day)
	f.invalid(err, "too soon")
	_, err = at(91 * day)
	f.invalid(err, "too soon")

	for age, want := range map[time.Duration]string{0: "", 89 * day: "before a new", 91 * day: "has expired"} {
		start := f.clock.t
		f.clock.t = start.Add(age)
		list, err := f.svc.List(t.Context(), f.store, f.issuer)
		f.clock.t = start
		if err != nil || (list[0].Warning == "") != (want == "") || !strings.Contains(list[0].Warning, want) {
			t.Errorf("after %s: %q %v", age, list[0].Warning, err)
		}
	}
}

func TestGenerate_checks(t *testing.T) {
	f := newFixture(t)
	first := f.generate(Generated{Subject: Subject{CommonName: "One"}})
	for text, g := range map[string]Generated{
		"common_name is required":    {},
		"common_name must have":      {Subject: Subject{CommonName: strings.Repeat("a", 65)}},
		"organization must have":     {Subject: Subject{CommonName: "a", Organization: "a\nb"}},
		"country":                    {Subject: Subject{CommonName: "a", Country: "au"}},
		"key_type":                   {Subject: Subject{CommonName: "a"}, KeyType: "rsa2048"},
		"lifetime_seconds must be":   {Subject: Subject{CommonName: "a"}, Lifetime: time.Hour},
		"longer than that of the":    {Subject: Subject{CommonName: "a"}, Lifetime: 48 * time.Hour, RootLifetime: 24 * time.Hour},
		"only for a new root":        {Subject: Subject{CommonName: "a"}, SameRootAs: &first.ID, RootLifetime: 48 * time.Hour},
		"without *":                  {Subject: Subject{CommonName: "a"}, PermittedDNSNames: []string{"*.a.test"}},
		"must be domain names":       {Subject: Subject{CommonName: "a"}, PermittedDNSNames: []string{".a.test"}},
		"must be domain names witho": {Subject: Subject{CommonName: "a"}, PermittedDNSNames: []string{"10.0.0.0"}},
	} {
		_, err := f.svc.Generate(t.Context(), f.store, f.issuer, g)
		f.invalid(err, text)
	}
	for _, name := range []string{"One", "ONE", "One Root"} {
		if _, err := f.svc.Generate(t.Context(), f.store, f.issuer, Generated{Subject: Subject{CommonName: name}}); !errors.Is(err, port.ErrExists) || !strings.Contains(err.Error(), "same subject") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := f.svc.Request(t.Context(), f.store, f.issuer, uuid.Nil, Subject{CommonName: name}, ""); !errors.Is(err, port.ErrExists) {
			t.Errorf("a CSR for %s: %v", name, err)
		}
	}
	other := uuid.New()
	if _, err := f.svc.Generate(t.Context(), f.store, f.issuer, Generated{Subject: Subject{CommonName: "a"}, SameRootAs: &other}); !errors.Is(err, port.ErrBadReference) {
		t.Error(err)
	}
}

func TestRotation(t *testing.T) {
	f := newFixture(t)
	old := f.active(Generated{RootLifetime: 0})
	l := f.mustSign(domain.UsageServer, "a.test")
	next := f.generate(Generated{})
	if len(f.bundle()) != 2 {
		t.Error("a CA that is ready must be in the bundle")
	}
	if l := f.mustSign(domain.UsageServer, "a.test"); l.CheckSignatureFrom(mustParse(f, old).cert) != nil {
		t.Error("the new CA signs before it is active")
	}
	f.must(f.svc.Activate(t.Context(), f.store, next))
	if l := f.mustSign(domain.UsageServer, "a.test"); l.CheckSignatureFrom(mustParse(f, next).cert) != nil {
		t.Error("the old CA still signs")
	}
	if len(f.bundle()) != 2 {
		t.Error("the old CA still has valid certificates")
	}

	// The retired CA can still revoke.
	f.must(f.signer().Revoke(t.Context(), l.pem, domain.RevokedSuperseded))
	if !f.onCRL(old.ID, l.Certificate) || f.onCRL(next.ID, l.Certificate) {
		t.Error("not on the CRL of the CA that signed it")
	}
	f.clock.t = f.clock.t.Add(DefaultLifetime + time.Hour)
	if b := f.bundle(); len(b) != 1 || !b[0].Equal(mustParse(f, next).root()) {
		t.Errorf("%d roots after the old certificates expired", len(b))
	}

	// Another CA below the same root changes nothing for whoever trusts it.
	third := f.generate(Generated{SameRootAs: &next.ID})
	if b := f.bundle(); len(b) != 1 || !mustParse(f, third).root().Equal(b[0]) {
		t.Errorf("%d roots", len(b))
	}
	f.must(f.svc.Activate(t.Context(), f.store, third))
	reload, err := f.store.GetAuthority(t.Context(), next.ID)
	f.must(err)
	f.invalid(f.svc.Activate(t.Context(), f.store, reload), "retired")

	// Revoked, it is on the root's CRL and not in use any more.
	f.must(f.svc.RevokeAuthority(t.Context(), f.store, third, domain.RevokedKeyCompromise))
	if !f.onCRL(*third.RootID, mustParse(f, third).cert) {
		t.Error("the root's CRL lacks the revoked CA")
	}
	if _, err := f.sign(domain.UsageServer, 0, "a.test"); err == nil {
		t.Error("a revoked CA signs")
	}
}

func mustParse(f *fixture, a *domain.Authority) *authority {
	f.Helper()
	p, err := parse(a)
	f.must(err)
	return p
}

func TestCRL_isRenewedInTime(t *testing.T) {
	f := newFixture(t)
	a := f.active(Generated{})
	first := f.crl(a.ID)
	if !first.NextUpdate.Equal(f.clock.t.Add(crlValidity)) || len(first.RevokedCertificateEntries) != 0 || first.Number.Int64() < f.clock.t.Unix() {
		t.Errorf("%+v", first)
	}
	f.svc.poll(t.Context())
	if f.crl(a.ID).Number.Cmp(first.Number) != 0 {
		t.Error("signed again although nothing changed")
	}
	f.clock.t = f.clock.t.Add(crlRenewal)
	f.svc.poll(t.Context())
	if second := f.crl(a.ID); second.Number.Cmp(first.Number) <= 0 || !second.NextUpdate.After(first.NextUpdate) {
		t.Errorf("not renewed: %v", second.Number)
	}
	l := f.mustSign(domain.UsageServer, "a.test")
	// A crash right after storing the revocation leaves the CRL to the next poll of any replica.
	_, err := f.store.RevokeIssued(t.Context(), a.ID, l.SerialNumber.Text(16), domain.RevokedKeyCompromise, f.clock.t)
	f.must(err)
	if f.onCRL(a.ID, l.Certificate) {
		t.Fatal("the test proves nothing")
	}
	f.svc.poll(t.Context())
	if crl := f.crl(a.ID); len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Errorf("%+v", crl.RevokedCertificateEntries)
	}
}

func TestRevoke(t *testing.T) {
	f := newFixture(t)
	a := f.active(Generated{})
	l := f.mustSign(domain.UsageServer, "a.test")
	f.invalid(f.signer().Revoke(t.Context(), l.pem, "nonsense"), "reason")
	stranger := certtest.Server(t, nil, "a.test")
	if err := f.signer().Revoke(t.Context(), stranger.PEM(), domain.RevokedSuperseded); !errors.Is(err, port.ErrNotSupported) {
		t.Error(err)
	}
	for range 2 { // may be repeated
		if _, err := f.revokeSerial(t.Context(), f.store, f.issuer.ID, l.SerialNumber.Text(16), domain.RevokedSuperseded); err != nil {
			t.Error(err)
		}
	}
	if !f.onCRL(a.ID, l.Certificate) || len(f.crl(a.ID).RevokedCertificateEntries) != 1 {
		t.Error("not once on the CRL")
	}
	if _, err := f.revokeSerial(t.Context(), f.store, uuid.New(), l.SerialNumber.Text(16), domain.RevokedSuperseded); !errors.Is(err, port.ErrNotFound) {
		t.Errorf("through another issuer: %v", err)
	}
	_, serial := domain.LeafIdentity(a.CertificatePEM)
	_, err := f.revokeSerial(t.Context(), f.store, f.issuer.ID, serial, domain.RevokedSuperseded)
	f.invalid(err, "certificate of a CA")
	f.clock.t = f.clock.t.Add(DefaultLifetime)
	_, err = f.revokeSerial(t.Context(), f.store, f.issuer.ID, l.SerialNumber.Text(16), domain.RevokedSuperseded)
	f.invalid(err, "expired")
}

func TestImport_checks(t *testing.T) {
	f := newFixture(t)
	sign := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	limit := func(n int) certtest.Option {
		return certtest.Change(func(c *x509.Certificate) { c.KeyUsage, c.MaxPathLen, c.MaxPathLenZero = sign, n, n == 0 })
	}
	unlimited := certtest.Change(func(c *x509.Certificate) { c.KeyUsage, c.MaxPathLen = sign, -1 })
	root := certtest.CA(t, nil, "root", limit(2), certtest.Valid(-1, 400))
	middle := certtest.CA(t, root, "middle", limit(1), certtest.Valid(-1, 300))
	good := certtest.CA(t, middle, "good", limit(0), certtest.Valid(-1, 200))
	tight := certtest.CA(t, nil, "tight", limit(1), certtest.Valid(-1, 400))
	between := certtest.CA(t, tight, "between", unlimited)
	deep := certtest.CA(t, between, "deep", limit(0))
	expiredRoot := certtest.CA(t, nil, "expired", limit(1), certtest.Valid(-10, -1))
	free := certtest.CA(t, nil, "free", limit(1), certtest.Valid(-1, 400))
	join := func(list ...*certtest.Cert) string {
		var b strings.Builder
		for _, c := range list {
			b.Write(c.PEM())
		}
		return b.String()
	}
	server := certtest.Server(t, free, "a")
	noLimit := certtest.CA(t, free, "a", unlimited)
	one := certtest.CA(t, free, "a", limit(1))
	noCRL := certtest.CA(t, free, "a", limit(0), certtest.Change(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign }))
	expired := certtest.CA(t, free, "a", limit(0), certtest.Valid(-10, -1))
	below := certtest.CA(t, expiredRoot, "a", limit(0))
	for name, tc := range map[string]struct {
		pem  string
		key  *certtest.Cert
		want string
	}{
		"other key":        {join(good, middle, root), middle, "key does not belong"},
		"nothing":          {"", good, "missing"},
		"text":             {"x" + join(good), good, "nothing else"},
		"key in the chain": {join(good) + string(good.KeyPEM(t)), good, "certificates only"},
		"no root":          {join(good, middle), good, "chain must go up"},
		"no middle":        {join(good, root), good, "chain must go up"},
		"a root":           {join(root), root, "this is a root"},
		"not a CA":         {join(server, free), server, "not for a CA"},
		"no path length":   {join(noLimit, free), noLimit, "pathlen:0"},
		"path length 1":    {join(one, free), one, "pathlen:0"},
		"too deep":         {join(deep, between, tight), deep, "allows only 1 CAs below it"},
		"no CRLs":          {join(noCRL, free), noCRL, "cRLSign"},
		"expired":          {join(expired, free), expired, "is valid from"},
		"root expired":     {join(below, expiredRoot), below, "is valid from"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.svc.Import(t.Context(), f.store, f.issuer, uuid.Nil, []byte(tc.pem), tc.key.KeyPEM(t))
			f.invalid(err, tc.want)
		})
	}

	a, err := f.svc.Import(t.Context(), f.store, f.issuer, uuid.Nil, []byte(join(good, root, middle)), good.KeyPEM(t))
	f.must(err)
	f.must(f.svc.Activate(t.Context(), f.store, a))
	l := f.mustSign(domain.UsageServer, "a.test")
	if chain, err := parseCertificates(l.chain); err != nil || len(chain) != 2 || !chain[1].Equal(middle.Certificate) {
		t.Errorf("chain %v %v", chain, err)
	}
	if b := f.bundle(); len(b) != 1 || !b[0].Equal(root.Certificate) {
		t.Errorf("bundle %v", b)
	}
	if _, err := f.svc.Import(t.Context(), f.store, f.newIssuer("second"), uuid.Nil, []byte(join(good, root, middle)), good.KeyPEM(t)); !errors.Is(err, port.ErrExists) {
		t.Errorf("imported twice: %v", err)
	}
	renewed := certtest.CA(t, nil, "good", limit(1), certtest.Valid(-1, 400))
	sameName := certtest.CA(t, renewed, "good", limit(0), certtest.Valid(-1, 200))
	if _, err := f.svc.Import(t.Context(), f.store, f.issuer, uuid.Nil, []byte(join(sameName, renewed)), sameName.KeyPEM(t)); !errors.Is(err, port.ErrExists) || !strings.Contains(err.Error(), "same subject") {
		t.Errorf("another CA with the same subject: %v", err)
	}

	// It may have signed certificates elsewhere, which stay valid after the rotation.
	f.must(f.svc.Activate(t.Context(), f.store, f.generate(Generated{})))
	start := f.clock.t
	f.clock.t = start.Add(DefaultLifetime + day)
	warning := func() string {
		t.Helper()
		list, err := f.svc.List(t.Context(), f.store, f.issuer)
		f.must(err)
		return list[slices.IndexFunc(list, func(s Status) bool { return s.ID == a.ID })].Warning
	}
	if b := f.bundle(); len(b) != 2 || !strings.Contains(warning(), "was imported") {
		t.Errorf("%d roots, warning %q", len(b), warning())
	}
	f.svc.poll(t.Context())
	if crl := f.crl(a.ID); !crl.NextUpdate.After(f.clock.t) {
		t.Errorf("the CRL expired on %s", crl.NextUpdate)
	}
	if err := f.store.DeleteAuthority(t.Context(), f.issuer.ID, a.ID, false, f.clock.t); !errors.Is(err, port.ErrInUse) || !strings.Contains(err.Error(), "imported") {
		t.Errorf("deleted by accident: %v", err)
	}
	f.clock.t = start.Add(201 * day)
	if b := f.bundle(); len(b) != 1 || warning() != "" {
		t.Errorf("%d roots after it expired, warning %q", len(b), warning())
	}
	f.must(f.store.DeleteAuthority(t.Context(), f.issuer.ID, a.ID, false, f.clock.t))
	if _, err := f.svc.Import(t.Context(), f.store, f.issuer, uuid.Nil, []byte(join(good, root, middle)), []byte("SECRET")); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("got %v", err)
	}
}

func TestRootKey(t *testing.T) {
	f := newFixture(t)
	a := f.active(Generated{Subject: Subject{CommonName: "Home"}})
	const password = "correct horse battery"
	audits := 0
	export := func(password string, auditErr error) ([]byte, error) {
		return f.svc.ExportRootKey(t.Context(), f.store, a, password, func() error { audits++; return auditErr })
	}
	_, err := export("short", nil)
	f.invalid(err, "password")
	_, err = export("pässword is not ASCII", nil)
	f.invalid(err, "ASCII")
	if err := f.svc.DeleteRootKey(t.Context(), f.store, a, false); !errors.Is(err, port.ErrInUse) {
		t.Errorf("deleted without an export: %v", err)
	}
	broken := errors.New("no audit log")
	if file, err := export(password, broken); !errors.Is(err, broken) || file != nil {
		t.Errorf("exported without a record: %v", err)
	}
	file, err := export(password, nil)
	f.must(err)
	// As a DER integer, for the MAC, the certificate and the key.
	if n := bytes.Count(file, []byte{2, 3, 0x09, 0x27, 0xc0}); n != 3 {
		t.Errorf("600,000 iterations in %d of 3 places", n)
	}
	key, cert, err := pkcs12.Decode(file, password)
	if err != nil || cert.Subject.CommonName != "Home Root" || key == nil {
		t.Fatalf("%v %v", cert, err)
	}
	if file, err := export(password, nil); err == nil || file != nil || audits != 2 {
		t.Errorf("exported twice: %v", err)
	}
	dir := t.TempDir()
	f.must(os.WriteFile(filepath.Join(dir, "root.p12"), file, 0o600))
	runDocs(t, dir, "check-export", password)

	f.must(f.svc.DeleteRootKey(t.Context(), f.store, a, false))
	if crl := f.crl(*a.RootID); !crl.NextUpdate.Equal(cert.NotAfter) {
		t.Errorf("the last CRL expires on %s", crl.NextUpdate)
	}
	f.clock.t = f.clock.t.Add(30 * day)
	f.svc.poll(t.Context())
	f.mustSign(domain.UsageServer, "a.test")
	_, err = f.svc.Generate(t.Context(), f.store, f.issuer, Generated{Subject: Subject{CommonName: "x"}, SameRootAs: &a.ID})
	f.invalid(err, "not here")
	f.must(f.svc.RevokeAuthority(t.Context(), f.store, a, domain.RevokedKeyCompromise))
	list, err := f.svc.List(t.Context(), f.store, f.issuer)
	if err != nil || !strings.Contains(list[0].Warning, "does not know") {
		t.Errorf("%+v %v", list, err)
	}
}

// The commands in docs/internal-ca.md make a root and sign the CSR.
func TestOfflineRoot_asDocumented(t *testing.T) {
	f := newFixture(t)
	needs(t, "openssl")
	dir := t.TempDir()
	runDocs(t, dir, "create-root", "offline secret")
	a, err := f.svc.Request(t.Context(), f.store, f.issuer, uuid.Nil, Subject{CommonName: "Example Issuing CA 2026", Organization: "Example"}, "")
	f.must(err)
	f.invalid(f.svc.Activate(t.Context(), f.store, a), "pending")
	if _, err := f.signer().TrustBundle(t.Context()); err == nil {
		t.Error("a pending CA is in the bundle")
	}
	f.must(os.WriteFile(filepath.Join(dir, "issuing.csr"), a.CSRPEM, 0o600))
	runDocs(t, dir, "sign-csr", "offline secret")
	chain, err := os.ReadFile(filepath.Join(dir, "chain.pem"))
	f.must(err)
	f.invalid(f.svc.Complete(t.Context(), f.store, a, []byte("x")), "certificates")
	f.clock.t = time.Now().UTC() // the certificate is from this second
	f.must(f.svc.Complete(t.Context(), f.store, a, chain))
	f.invalid(f.svc.Complete(t.Context(), f.store, a, chain), "already")
	f.must(f.svc.Activate(t.Context(), f.store, a))
	l := f.mustSign(domain.UsageServer, "www.internal.example.com")
	_, err = f.sign(domain.UsageServer, 0, "www.example.com")
	f.invalid(err, "limited to other names")
	_, err = f.sign(domain.UsageServer, 0, "10.0.0.1")
	f.invalid(err, "limited to other names")
	v := newVerifier(f, l, a)
	v.check(true, "-crl_check")
	runDocs(t, dir, "revoke-ca", "offline secret")
	rootCRL, err := os.ReadFile(filepath.Join(dir, "root.crl.pem"))
	f.must(err)
	v.crls = append(v.crls, rootCRL...)
	v.check(false, "-crl_check_all")
}

// verifier asks OpenSSL about a certificate.
type verifier struct {
	*fixture
	dir  string
	leaf *leaf
	crls []byte
}

func newVerifier(f *fixture, l *leaf, a *domain.Authority) *verifier {
	f.Helper()
	needs(f.T, "openssl")
	v := &verifier{fixture: f, dir: f.TempDir(), leaf: l}
	v.addCRL(a.ID)
	return v
}

func (v *verifier) addCRL(id uuid.UUID) {
	v.Helper()
	v.crls = append(v.crls, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: v.crl(id).Raw})...)
}

func (v *verifier) check(want bool, args ...string) {
	v.Helper()
	for name, b := range map[string][]byte{"leaf": v.leaf.pem, "chain": v.leaf.chain, "roots": encode(v.bundle()...), "crls": v.crls} {
		v.must(os.WriteFile(filepath.Join(v.dir, name), b, 0o600))
	}
	args = append([]string{
		"verify", "-x509_strict", "-CAfile", "roots", "-untrusted", "chain", "-CRLfile", "crls",
		"-attime", strconv.FormatInt(v.clock.t.Unix(), 10),
	}, append(args, "leaf")...)
	cmd := exec.CommandContext(v.Context(), "openssl", args...)
	cmd.Dir = v.dir
	out, err := cmd.CombinedOutput()
	if (err == nil) != want || !want && !strings.Contains(string(out), "certificate revoked") {
		v.Errorf("openssl %v: %v, want %v: %s", args, err, want, out)
	}
}

func TestOpenSSL_agrees(t *testing.T) {
	f := newFixture(t)
	a := f.active(Generated{PermittedDNSNames: []string{"corp.test"}})
	l, other := f.mustSign(domain.UsageServer, "a.corp.test"), f.mustSign(domain.UsageServer, "b.corp.test")
	v := newVerifier(f, l, a)
	v.addCRL(*a.RootID)
	v.check(true, "-crl_check_all", "-purpose", "sslserver", "-verify_hostname", "a.corp.test")
	f.must(f.signer().Revoke(t.Context(), l.pem, domain.RevokedKeyCompromise))
	v = newVerifier(f, l, a)
	v.check(false, "-crl_check")
	v.leaf = other
	v.check(true, "-crl_check")
	f.must(f.svc.RevokeAuthority(t.Context(), f.store, a, domain.RevokedCessationOfOperation))
	f.active(Generated{SameRootAs: &a.ID, Subject: Subject{CommonName: "next"}}) // keeps the root in the bundle
	v = newVerifier(f, other, a)
	v.addCRL(*a.RootID)
	v.check(false, "-crl_check_all")
}

func TestMutualTLS(t *testing.T) {
	f := newFixture(t)
	f.active(Generated{})
	server, client := f.mustSign(domain.UsageServer, "localhost", "127.0.0.1"), f.mustSign(domain.UsageClient, "client.test")
	stranger := certtest.Server(t, nil, "client.test", certtest.Change(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }))
	pool := x509.NewCertPool()
	for _, c := range f.bundle() {
		pool.AddCert(c)
	}
	pair := func(l *leaf) tls.Certificate {
		p, err := tls.X509KeyPair(append(slices.Clone(l.pem), l.chain...), l.key)
		f.must(err)
		return p
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello " + r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	srv.Config.ErrorLog = nil
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair(server)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	strangerPair := tls.Certificate{Certificate: [][]byte{stranger.Raw}, PrivateKey: stranger.Key}
	for name, tc := range map[string]struct {
		certs []tls.Certificate
		ok    bool
	}{"client": {[]tls.Certificate{pair(client)}, true}, "none": {nil, false}, "server's": {[]tls.Certificate{pair(server)}, false}, "stranger": {[]tls.Certificate{strangerPair}, false}} {
		config := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		if tc.certs != nil { // sent even if the server did not ask for its CA
			config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tc.certs[0], nil }
		}
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: config}}
		res, err := c.Get(srv.URL)
		if err == nil {
			_ = res.Body.Close()
		}
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		c.CloseIdleConnections()
	}

	needs(t, "curl")
	dir := t.TempDir()
	for name, b := range map[string][]byte{"cert": append(slices.Clone(client.pem), client.chain...), "key": client.key, "roots": encode(f.bundle()...)} {
		f.must(os.WriteFile(filepath.Join(dir, name), b, 0o600))
	}
	curl := func(args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), "curl", append([]string{"-sS", "--noproxy", "*", "--cacert", "roots", srv.URL}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := curl("--cert", "cert", "--key", "key"); err != nil || out != "hello client.test" {
		t.Errorf("curl: %q %v", out, err)
	}
	if out, err := curl(); err == nil {
		t.Errorf("curl without a certificate: %q", out)
	}
}

func needs(t *testing.T, program string) {
	t.Helper()
	if _, err := exec.LookPath(program); err != nil {
		t.Skip(err)
	}
}

// runDocs runs a block of commands from docs/internal-ca.md.
func runDocs(t *testing.T, dir, block, password string) {
	t.Helper()
	needs(t, "openssl")
	doc, err := os.ReadFile("../../docs/internal-ca.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)<!-- run: " + block + " -->\n```sh\n(.*?)```").FindSubmatch(doc)
	if m == nil {
		t.Fatalf("no block %s", block)
	}
	cmd := exec.CommandContext(t.Context(), "sh", "-eu", "-c", string(m[1]))
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "ROOT_PASSWORD="+password)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", block, err, out)
	}
}

func TestSign_compromisedKey(t *testing.T) {
	f := newFixture(t)
	f.active(Generated{})
	csr, _, err := crypto.GenerateCSR(&domain.Certificate{Domains: []string{"x.test"}}, "ec256")
	f.must(err)
	sign := func() (*port.SignedCertificate, error) {
		return f.signer().Sign(t.Context(), port.SignRequest{CSR: csr, CertificateID: uuid.New(), Names: []string{"a.test"}, Usage: domain.UsageServer})
	}
	first, err := sign()
	f.must(err)
	second, err := sign()
	f.must(err)
	f.must(f.signer().Revoke(t.Context(), first.CertificatePEM, domain.RevokedSuperseded))
	if _, err := sign(); err != nil {
		t.Errorf("only replaced: %v", err)
	}
	// Learned later, about a certificate that was already revoked.
	f.must(f.signer().Revoke(t.Context(), first.CertificatePEM, domain.RevokedKeyCompromise))
	_, err = sign()
	f.invalid(err, "make a new one")
	f.issuer = f.newIssuer("other")
	f.active(Generated{})
	_, err = sign()
	f.invalid(err, "make a new one")
	f.must(f.signer().Revoke(t.Context(), second.CertificatePEM, domain.RevokedKeyCompromise))
	f.mustSign(domain.UsageServer, "a.test")
}

func TestRevokeAuthority_sharedRoot(t *testing.T) {
	f := newFixture(t)
	f.svc.PublicURL = ""
	stolen := f.active(Generated{Lifetime: 100 * day})
	next := f.active(Generated{SameRootAs: &stolen.ID})
	warning := func(id uuid.UUID) string {
		t.Helper()
		list, err := f.svc.List(t.Context(), f.store, f.issuer)
		f.must(err)
		return list[slices.IndexFunc(list, func(s Status) bool { return s.ID == id })].Warning
	}
	f.must(f.svc.RevokeAuthority(t.Context(), f.store, stolen, domain.RevokedKeyCompromise))
	if w := warning(stolen.ID); len(f.bundle()) != 1 || !strings.Contains(w, "still in the trust bundle") || !strings.Contains(w, "do not check the root's CRL") || warning(next.ID) != "" {
		t.Errorf("warning %q", w)
	}
	// The root's last CRL still says it.
	f.must(f.svc.DeleteRootKey(t.Context(), f.store, stolen, true))
	if w := warning(stolen.ID); !strings.Contains(w, "do not check the root's CRL") {
		t.Errorf("warning %q", w)
	}
	third, err := f.svc.Generate(t.Context(), f.store, f.issuer, Generated{Subject: Subject{CommonName: "third"}})
	f.must(err)
	f.must(f.svc.RevokeAuthority(t.Context(), f.store, next, domain.RevokedKeyCompromise))
	if w := warning(next.ID); !strings.Contains(w, "does not know") || strings.Contains(w, "still in the trust bundle") {
		t.Errorf("without the root's key: %q", w)
	}
	if w := warning(stolen.ID); w != "" || len(f.bundle()) != 1 {
		t.Errorf("no other CA has the root: %q", w)
	}
	f.must(f.svc.RevokeAuthority(t.Context(), f.store, third, domain.RevokedSuperseded))
	if b, err := f.signer().TrustBundle(t.Context()); !errors.Is(err, port.ErrNoTrustedCA) {
		t.Errorf("%s %v", b, err)
	}
	f.clock.t = f.clock.t.Add(3650 * day)
	if w := warning(next.ID); w != "" {
		t.Errorf("after it expired: %q", w)
	}
}

func TestExpiredCA(t *testing.T) {
	f := newFixture(t)
	a := f.active(Generated{Lifetime: 200 * day, RootLifetime: 300 * day})
	l := f.mustSign(domain.UsageServer, "a.test")
	f.clock.t = f.clock.t.Add(200*day + time.Hour)
	_, err := f.sign(domain.UsageServer, 0, "a.test")
	f.invalid(err, "too soon")
	list, err := f.svc.List(t.Context(), f.store, f.issuer)
	f.must(err)
	if !strings.Contains(list[0].Warning, "has expired") {
		t.Errorf("warning %q", list[0].Warning)
	}
	if b, err := f.signer().TrustBundle(t.Context()); !errors.Is(err, port.ErrNoTrustedCA) {
		t.Errorf("trusted: %s %v", b, err)
	}
	_, err = f.revokeSerial(t.Context(), f.store, f.issuer.ID, l.SerialNumber.Text(16), domain.RevokedSuperseded)
	f.invalid(err, "expired")
	due, err := f.svc.CRLs.ListDueCRLs(t.Context(), f.clock.t)
	if err != nil || len(due) != 1 || due[0].AuthorityID != *a.RootID {
		t.Errorf("CRLs due: %v %v", due, err)
	}
	f.svc.poll(t.Context())
	if n := f.crl(*a.RootID).NextUpdate; !n.After(f.clock.t) {
		t.Errorf("the root's CRL expired on %s", n)
	}

	// A new one takes over, and only the root's key holds the old one.
	next := f.active(Generated{})
	f.mustSign(domain.UsageServer, "a.test")
	if b := f.bundle(); len(b) != 1 || !b[0].Equal(mustParse(f, next).root()) {
		t.Errorf("%d roots", len(b))
	}
	f.must(f.svc.DeleteRootKey(t.Context(), f.store, a, true))
	f.must(f.store.DeleteAuthority(t.Context(), f.issuer.ID, a.ID, false, f.clock.t))
}

func (f *fixture) revokeSerial(ctx context.Context, store port.TenantStore, issuer uuid.UUID, serial string, reason domain.RevocationReason) (*domain.IssuedCertificate, error) {
	i, err := f.svc.FindSerial(ctx, store, issuer, serial)
	if err != nil {
		return nil, err
	}
	return i, f.svc.RevokeIssued(ctx, store, i, reason)
}
