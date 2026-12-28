package vaultpki

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
	"github.com/cert-herder/cert-herder/internal/vaultlogin"
)

const secretID = "the-secret-id"

// fakeVault is a PKI mount behind AppRole.
type fakeVault struct {
	t   *testing.T
	url string

	mu       sync.Mutex
	root, ca *certtest.Cert
	logins   int
	requests []string
	// cas, if set, is the chain in the answer to a request to sign.
	cas    []*certtest.Cert
	bodies []map[string]any
	refuse bool // logins
	hang   bool // closes every connection
	// answer, if set, replaces the answer to a request below the mount.
	answer map[string]reply
	// leaf changes the signed certificate.
	leaf func(*x509.Certificate)
}

type reply struct {
	status int
	body   any
	page   string // sent as it is, in place of body
}

func newFakeVault(t *testing.T) *fakeVault {
	f := &fakeVault{t: t, answer: map[string]reply{}}
	f.root = certtest.CA(t, nil, "root")
	f.ca = certtest.CA(t, f.root, "issuing")
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	f.url = s.URL
	return f
}

func (f *fakeVault) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	f.requests = append(f.requests, r.Method+" "+path)
	if f.hang {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.(*net.TCPConn).Close()
		}
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	send := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(status int, message string) { send(status, map[string]any{"errors": []string{message}}) }
	data := func(v any) { send(http.StatusOK, map[string]any{"data": v}) }
	switch {
	case path == "sys/health":
		send(http.StatusOK, map[string]any{})
	case path == "auth/approle/login":
		f.logins++
		if f.refuse || body["secret_id"] != secretID {
			fail(http.StatusBadRequest, "invalid role or secret ID")
			return
		}
		send(http.StatusOK, map[string]any{"auth": map[string]any{"client_token": "the-token", "lease_duration": 3600}})
	case path == "sys/internal/ui/mounts":
		data(map[string]any{})
	case f.answer[path].page != "":
		w.WriteHeader(f.answer[path].status)
		_, _ = io.WriteString(w, f.answer[path].page)
	case f.answer[path].status != 0:
		send(f.answer[path].status, f.answer[path].body)
	case path == "pki/sign/web":
		f.bodies = append(f.bodies, body)
		data(f.sign(body))
	case path == "pki/revoke":
		f.bodies = append(f.bodies, body)
		data(map[string]any{})
	default:
		fail(http.StatusNotFound, "no handler for route")
	}
}

func (f *fakeVault) sign(body map[string]any) map[string]any {
	block, _ := pem.Decode([]byte(body["csr"].(string)))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		f.t.Error(err)
		return nil
	}
	text := func(k string) string { s, _ := body[k].(string); return s }
	ttl := 24 * time.Hour
	if s := text("ttl"); s != "" {
		ttl, _ = time.ParseDuration(s)
	}
	leaf := certtest.Server(f.t, f.ca, "x", certtest.Change(func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: text("common_name")}
		c.DNSNames, c.IPAddresses = nil, nil
		if s := text("alt_names"); s != "" {
			c.DNSNames = strings.Split(s, ",")
		}
		if s := text("ip_sans"); s != "" {
			for _, ip := range strings.Split(s, ",") {
				c.IPAddresses = append(c.IPAddresses, net.ParseIP(ip))
			}
		}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		c.NotAfter = time.Now().Add(ttl)
		if f.leaf != nil {
			f.leaf(c)
		}
	}), certtest.WithKey(&publicOnly{csr.PublicKey}))
	cas := []string{string(f.ca.PEM()), string(f.root.PEM())}
	if f.cas != nil {
		cas = nil
		for _, c := range f.cas {
			cas = append(cas, string(c.PEM()))
		}
	}
	return map[string]any{"certificate": string(leaf.PEM()), "issuing_ca": string(f.ca.PEM()), "ca_chain": cas}
}

// publicOnly lets certtest certify a public key.
type publicOnly struct{ key crypto.PublicKey }

func (p *publicOnly) Public() crypto.PublicKey { return p.key }

func (p *publicOnly) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("no private key")
}

type fixture struct {
	t        *testing.T
	all      *sqlstore.Store
	store    port.TenantStore
	vault    *fakeVault
	provider *Provider
	issuer   *domain.Issuer

	mu  sync.Mutex
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	db, err := sqlstore.Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	all := sqlstore.New(db, "sqlite")
	f := &fixture{t: t, all: all, store: all.Tenant(domain.DefaultTenant), vault: newFakeVault(t), now: time.Now()}
	f.provider = New(f.clock, nil, true)
	f.issuer = &domain.Issuer{Name: "pki", Type: domain.IssuerVaultPKI, Secrets: domain.Secrets{domain.SecretVaultSecretID: secretID}}
	if err := f.issuer.ValidateVaultPKI(domain.VaultPKIConfig{
		Address: f.vault.url, Role: "web", Auth: domain.VaultAuth{Method: "approle", RoleID: "the-role"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CreateIssuer(t.Context(), f.issuer); err != nil {
		t.Fatal(err)
	}
	f.now = time.Now() // not before the issuer's last change, which would count as a repair
	return f
}

func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func (f *fixture) signer() port.Signer {
	f.t.Helper()
	s, err := f.provider.Signer(f.t.Context(), f.store, f.issuer)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func request(t *testing.T, names ...string) port.SignRequest {
	t.Helper()
	key := certtest.Server(t, nil, "x").Key
	der, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "from-the-csr"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return port.SignRequest{
		CSR: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), CertificateID: uuid.New(), Names: names,
		Usage: domain.UsageBoth,
	}
}

func TestSign(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("a", 60) + ".example.com"
	r := request(t, long, "b.example.com", "10.0.0.1", "c.example.com")
	r.Lifetime = time.Hour
	got, err := f.signer().Sign(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	body := f.vault.bodies[0]
	delete(body, "csr")
	want := map[string]any{
		"common_name": "b.example.com", "alt_names": long + ",b.example.com,c.example.com", "ip_sans": "10.0.0.1",
		"ttl": "3600s", "format": "pem",
	}
	if len(body) != len(want) {
		t.Errorf("sent %v", body)
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("%s: sent %v", k, body[k])
		}
	}
	if string(got.ChainPEM) != string(f.vault.ca.PEM()) || strings.Count(string(got.CertificatePEM), "BEGIN") != 1 {
		t.Errorf("chain without the root, leaf alone: %s%s", got.CertificatePEM, got.ChainPEM)
	}

	// A name too long for a common name, alone, is only an alternative name. No ttl leaves it to the role.
	if _, err := f.signer().Sign(t.Context(), request(t, long)); err != nil {
		t.Fatal(err)
	}
	if body := f.vault.bodies[1]; body["common_name"] != nil || body["ttl"] != nil || body["alt_names"] != long {
		t.Errorf("sent %v", body)
	}
	if f.vault.logins != 1 {
		t.Errorf("%d logins, want 1", f.vault.logins)
	}
}

func TestSignRejectsBadRequests(t *testing.T) {
	f := newFixture(t)
	forged := request(t, "a.test")
	forged.CSR = []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")
	for _, r := range []port.SignRequest{forged, request(t), request(t, "a.test,b.test")} {
		var invalid domain.InvalidError
		if _, err := f.signer().Sign(t.Context(), r); !errors.As(err, &invalid) {
			t.Errorf("%v: got %v", r.Names, err)
		}
	}
	if len(f.vault.requests) != 0 {
		t.Errorf("sent %v", f.vault.requests)
	}
}

func TestSignRefusals(t *testing.T) {
	vaultSays := func(status int, message string) reply {
		return reply{status: status, body: map[string]any{"errors": []string{message}}}
	}
	f := newFixture(t)
	for _, c := range []struct {
		reply     reply
		permanent bool
		want      string
	}{
		{vaultSays(400, "unknown role: web"), true, `there is no role "web"`},
		{vaultSays(400, "common name a.test not allowed by this role"), true, "does not allow a name"},
		{vaultSays(400, "role requires keys of type rsa"), true, "key_type=any"},
		{vaultSays(400, "the common_name field is required, or ..."), true, "require_cn=false"},
		{vaultSays(400, "cannot satisfy request, as TTL would result in notAfter of x that is beyond the expiration of the CA certificate"), true, "renew the CA"},
		{vaultSays(403, "permission denied"), true, "does not allow update on pki/sign/web"},
		{vaultSays(503, "Vault is sealed"), false, "sealed"},
		{vaultSays(500, "internal error"), false, "status 500"},
		{vaultSays(429, "quota exceeded"), false, "429"},
	} {
		f.vault.set(func() { f.vault.answer["pki/sign/web"] = c.reply })
		_, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		var invalid domain.InvalidError
		if err == nil || errors.As(err, &invalid) != c.permanent || !strings.Contains(err.Error(), c.want) {
			t.Errorf("got %v, want %q, permanent %v", err, c.want, c.permanent)
		}
		if err != nil && (strings.Contains(err.Error(), secretID) || strings.Contains(err.Error(), "the-token")) {
			t.Errorf("a secret in %v", err)
		}
	}
}

func TestSignChecksTheRole(t *testing.T) {
	f := newFixture(t)
	for want, change := range map[string]func(*x509.Certificate){
		"use_csr_sans=false":        func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "evil.test") },
		"use_csr_common_name=false": func(c *x509.Certificate) { c.Subject.CommonName = "from-the-csr" },
		"client_flag=true":          func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"server_flag=true":          func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
	} {
		f.vault.set(func() { f.vault.leaf = change })
		_, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		var invalid domain.InvalidError
		if !errors.As(err, &invalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

// Refused logins are counted in the store, so that nothing else with the same role goes on to try.
func TestRefusedLoginsAreCounted(t *testing.T) {
	f := newFixture(t)
	f.vault.refuse = true
	for range 10 {
		_, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		var invalid domain.InvalidError
		if !errors.Is(err, vaultclient.ErrLogin) || errors.As(err, &invalid) || strings.Contains(err.Error(), secretID) {
			t.Fatalf("got %v", err)
		}
	}
	if f.vault.logins != 1 {
		t.Fatalf("%d logins, want 1", f.vault.logins)
	}

	// A changed issuer is tried at once, but only while the role has attempts left.
	change := func() {
		t.Helper()
		if err := f.store.UpdateIssuer(t.Context(), f.issuer); err != nil {
			t.Fatal(err)
		}
		_, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		if !errors.Is(err, vaultclient.ErrLogin) {
			t.Fatal(err)
		}
	}
	for range 5 {
		change()
	}
	// Each new revision may use the attempt that is kept for it, but one is always left before Vault would lock.
	if f.vault.logins != vaultlogin.MaxRefusals {
		t.Fatalf("%d logins, want %d", f.vault.logins, vaultlogin.MaxRefusals)
	}

	// Deliveries with the role are held by the same count.
	d := &domain.Destination{
		Name: "kv", Type: domain.DestinationVaultKV, Secrets: domain.Secrets{domain.SecretVaultSecretID: "another"},
		Config: []byte(`{"address":"` + f.vault.url + `","mount":"kv","auth":{"method":"approle","role_id":"the-role"}}`),
	}
	if err := f.store.CreateDestination(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	l, _, err := vaultlogin.OfDestination(d)
	if err != nil {
		t.Fatal(err)
	}
	gate := vaultlogin.Gate{Now: f.clock}.For(f.store, slog.Default(), l)
	if _, err := gate(t.Context()); !errors.Is(err, vaultclient.ErrLogin) {
		t.Fatalf("got %v", err)
	}

	// And a repaired role is used when the wait is over.
	f.vault.set(func() { f.vault.refuse = false })
	f.advance(vaultlogin.Retry)
	if _, err := f.signer().Sign(t.Context(), request(t, "a.test")); err != nil {
		t.Fatal(err)
	}
}

func TestServerThatDoesNotAnswer(t *testing.T) {
	f := newFixture(t)
	sign := func() error {
		_, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		return err
	}
	if err := sign(); err != nil {
		t.Fatal(err)
	}
	f.vault.set(func() { f.vault.hang = true })
	if err := sign(); err == nil || errors.Is(err, errPaused) {
		t.Fatal(err)
	}
	seen := func() int {
		f.vault.mu.Lock()
		defer f.vault.mu.Unlock()
		return len(f.vault.requests)
	}
	n := seen()
	if err := sign(); !errors.Is(err, errPaused) || seen() != n {
		t.Fatalf("got %v after %d requests", err, seen()-n)
	}
	f.advance(downPause)
	if err := sign(); errors.Is(err, errPaused) || seen() == n {
		t.Fatalf("one request tries after the pause: %v", err)
	}
	f.vault.set(func() { f.vault.hang = false })
	f.issuer.UpdatedAt = f.clock().Add(time.Second)
	if err := sign(); err != nil {
		t.Fatalf("a changed issuer is used at once: %v", err)
	}
}

func TestTrustBundle(t *testing.T) {
	f := newFixture(t)
	second := certtest.CA(t, nil, "second root")
	expired := certtest.CA(t, nil, "expired", certtest.Valid(-10, -1))
	ok := func(v any) reply { return reply{status: 200, body: map[string]any{"data": v}} }
	f.vault.answer = map[string]reply{
		"pki/cert/ca_chain":      ok(map[string]any{"certificate": string(f.vault.ca.PEM()), "ca_chain": string(f.vault.ca.PEM())}),
		"pki/issuers":            ok(map[string]any{"keys": []string{"a", "b"}}),
		"pki/issuer/a/json":      ok(map[string]any{"certificate": string(f.vault.ca.PEM()), "ca_chain": []string{string(f.vault.ca.PEM()), string(f.vault.root.PEM())}}),
		"pki/issuer/b/json":      ok(map[string]any{"certificate": string(second.PEM()), "ca_chain": []string{string(expired.PEM())}}),
		"pki/cert/ca":            ok(map[string]any{"certificate": string(f.vault.root.PEM())}),
		"pki/sign/web":           {},
		"sys/internal/ui/mounts": {},
	}
	want := func(certs ...*certtest.Cert) {
		t.Helper()
		got, err := f.signer().TrustBundle(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var w []string
		for _, c := range certs {
			w = append(w, string(c.PEM()))
		}
		if string(got) != strings.Join(w, "") {
			parsed, _ := parseAll(string(got))
			var names []string
			for _, c := range parsed {
				names = append(names, c.Subject.CommonName)
			}
			t.Errorf("got %v", names)
		}
	}
	want(f.vault.root, second, f.vault.ca)

	// Without the list, the default issuer's chain, and its certificate for the root.
	f.vault.set(func() {
		f.vault.answer["pki/issuers"] = reply{status: 403, body: map[string]any{"errors": []string{"permission denied"}}}
	})
	want(f.vault.root, f.vault.ca)
}

func TestRevoke(t *testing.T) {
	f := newFixture(t)
	leaf := certtest.Server(t, f.vault.ca, "a.test", certtest.Change(func(c *x509.Certificate) {
		c.SerialNumber.SetBytes([]byte{0x05, 0xab, 0x00, 0x10})
	}))
	if err := f.signer().Revoke(t.Context(), leaf.PEM(), domain.RevokedKeyCompromise); err != nil {
		t.Fatal(err)
	}
	if got := f.vault.bodies[0]["serial_number"]; got != "05:ab:00:10" {
		t.Errorf("sent %v", got)
	}
	f.vault.set(func() {
		f.vault.answer["pki/revoke"] = reply{status: 403, body: map[string]any{"errors": []string{"permission denied"}}}
	})
	err := f.signer().Revoke(t.Context(), leaf.PEM(), domain.RevokedUnspecified)
	var invalid domain.InvalidError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "does not allow update on pki/revoke") {
		t.Errorf("got %v", err)
	}
}

func TestIdleClientsAreDropped(t *testing.T) {
	f := newFixture(t)
	f.signer()
	f.advance(clientIdle + 1)
	other := *f.issuer
	other.ID = uuid.New()
	if _, err := f.provider.Signer(context.Background(), f.store, &other); err != nil {
		t.Fatal(err)
	}
	if len(f.provider.clients) != 1 {
		t.Errorf("%d clients", len(f.provider.clients))
	}
}

// Issuers at one server share what is known about it, but tenants do not.
func TestPauseIsPerTenantAndServer(t *testing.T) {
	f := newFixture(t)
	other := *f.issuer
	other.ID, other.Name = uuid.Nil, "second"
	if err := f.store.CreateIssuer(t.Context(), &other); err != nil {
		t.Fatal(err)
	}
	f.vault.set(func() { f.vault.hang = true })
	if _, err := f.signer().Sign(t.Context(), request(t, "a.test")); err == nil {
		t.Fatal("no answer")
	}
	other.UpdatedAt = f.clock().Add(-time.Hour) // not changed since
	s, err := f.provider.Signer(t.Context(), f.store, &other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(t.Context(), request(t, "a.test")); !errors.Is(err, errPaused) {
		t.Errorf("another issuer at the same server: %v", err)
	}
	elsewhere := other // behind the same proxy
	elsewhere.ID, elsewhere.Config = uuid.New(), []byte(strings.Replace(string(other.Config), f.vault.url, f.vault.url+"/second", 1))
	if s, err = f.provider.Signer(t.Context(), f.store, &elsewhere); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(t.Context(), request(t, "a.test")); err == nil || errors.Is(err, errPaused) {
		t.Errorf("another path at the same host: %v", err)
	}
	theirs := f.all.Tenant(f.tenant(t))
	their := *f.issuer
	their.ID = uuid.Nil
	if err := theirs.CreateIssuer(t.Context(), &their); err != nil {
		t.Fatal(err)
	}
	their.UpdatedAt = other.UpdatedAt
	if s, err = f.provider.Signer(t.Context(), theirs, &their); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(t.Context(), request(t, "a.test")); errors.Is(err, errPaused) {
		t.Errorf("another tenant: %v", err)
	}
}

func (f *fixture) tenant(t *testing.T) domain.TenantID {
	t.Helper()
	tenant := &domain.Tenant{Name: "other"}
	if err := f.all.CreateTenant(t.Context(), tenant); err != nil {
		t.Fatal(err)
	}
	return tenant.ID
}

func TestChainMustHaveSigned(t *testing.T) {
	f := newFixture(t)
	stranger := certtest.CA(t, nil, "stranger")
	between := certtest.CA(t, stranger, "not ours")
	answer := func(cas ...*certtest.Cert) {
		f.vault.set(func() { f.vault.cas = cas })
	}
	for name, cas := range map[string][]*certtest.Cert{
		"unrelated":       {stranger},
		"unrelated after": {f.vault.ca, between},
		"unrelated root":  {f.vault.ca, stranger},
	} {
		answer(cas...)
		_, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		var invalid domain.InvalidError
		if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "signed neither") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// A CA that two roots have signed has both certificates in the chain.
	root2 := certtest.CA(t, nil, "second root")
	cross := certtest.CA(t, root2, "issuing", certtest.WithKey(f.vault.ca.Key))
	// Vault can be told to send any order.
	for _, cas := range [][]*certtest.Cert{{f.vault.ca, f.vault.root, cross, root2}, {f.vault.ca, root2, f.vault.root, cross}, {root2, f.vault.root, f.vault.ca, cross}} {
		answer(cas...)
		got, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		if err != nil || string(got.ChainPEM) != string(f.vault.ca.PEM())+string(cross.PEM()) {
			t.Errorf("got %v", err)
		}
	}
}

// Go says nothing about names of kinds that it does not know, such as a Windows user principal name.
func TestSignRefusesOtherNames(t *testing.T) {
	f := newFixture(t)
	names := []asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("a.test")},
		{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{6, 1, 42, 160, 2, 5, 0}},
	}
	value, err := asn1.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	f.vault.set(func() {
		f.vault.leaf = func(c *x509.Certificate) {
			c.DNSNames = nil
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: value}}
		}
	})
	got, err := f.signer().Sign(t.Context(), request(t, "a.test"))
	if err == nil || !strings.Contains(err.Error(), "other names") {
		t.Errorf("got %v, %v", got, err)
	}
}

// A proxy or firewall in front of Vault can answer for it, and that may pass.
func TestPageFromSomethingElseIsNotPermanent(t *testing.T) {
	f := newFixture(t)
	for _, status := range []int{403, 404} {
		f.vault.set(func() { f.vault.answer["pki/sign/web"] = reply{status: status, page: "<html>Forbidden</html>"} })
		_, err := f.signer().Sign(t.Context(), request(t, "a.test"))
		var invalid domain.InvalidError
		if err == nil || errors.As(err, &invalid) || !strings.Contains(err.Error(), "not from Vault") {
			t.Errorf("%d: got %v", status, err)
		}
	}
}
