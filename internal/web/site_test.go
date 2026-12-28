package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/api"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/ca"
	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	deliverysvc "github.com/cert-herder/cert-herder/internal/service/delivery"
	"github.com/cert-herder/cert-herder/internal/service/importer"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

// site is the web interface on an empty database.
type site struct {
	testing.TB
	h      *Handlers
	st     *sqlstore.Store
	data   port.TenantStore
	cas    *ca.Service
	router http.Handler // with login, as in the program
	direct http.Handler // for the user in who
	who    domain.Principal
}

func newSite(t testing.TB) *site {
	t.Helper()
	db, err := sqlstore.Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	st := sqlstore.New(db, "sqlite")
	log := &audit.Logger{Repo: st}
	deliveries := deliverysvc.New(st, log, clock.Real{}, true)
	cas := &ca.Service{Stores: st, CRLs: st, PublicURL: "https://certs.test", Clock: clock.Real{}}
	// The built-in CA is real; other internal issuers would need their server.
	signer := func(ctx context.Context, store port.TenantStore, i *domain.Issuer) (port.Signer, error) {
		if i.Type != domain.IssuerBuiltin {
			return brokenCA{}, nil
		}
		return cas.Signer(ctx, store, i)
	}
	a := &api.Handlers{
		Stores: st, Tenants: st, Audit: log, ACME: &acmesvc.Service{Store: st, Audit: log, Stored: deliveries.VersionStored, Signer: signer}, CA: cas, Delivery: deliveries, DevMode: true,
		Import: &importer.Service{Stored: deliveries.VersionStored, Audit: log},
	}
	cfg := config.Config{PublicURL: "https://certs.test", Auth: config.AuthConfig{Mode: "basic", BasicUsersFile: "users"}}
	hash, err := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	users := auth.WithBasicUserLoader(func(string) (map[string]string, error) { return map[string]string{"alice": string(hash)}, nil })
	s := &site{TB: t, st: st, data: st.Tenant(domain.DefaultTenant), cas: cas}
	s.h = &Handlers{
		API: a.Routes(), Stores: st, Audit: log, Session: auth.NewSessionManager(cfg), AuthCfg: cfg.Auth, AuthOpts: []auth.MiddlewareOption{users},
		Limiter: auth.NewLoginLimiter(), PublicURL: cfg.PublicURL, RenewalLead: 30 * 24 * time.Hour,
	}
	r := chi.NewRouter()
	s.h.Mount(r)
	s.router = r
	d := chi.NewRouter()
	d.Use(secureHeaders, noStore)
	for _, rt := range s.h.routes() {
		d.Method(rt.method, rt.path, s.h.serve(rt))
	}
	s.direct = d
	s.as(domain.RoleAdmin)
	return s
}

func (s *site) as(role domain.Role) {
	s.who = domain.Principal{TenantID: domain.DefaultTenant, Role: role, Actor: "alice"}
}

func (s *site) must(err error) {
	s.Helper()
	if err != nil {
		s.Fatal(err)
	}
}

func formRequest(path string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func (s *site) send(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.direct.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), s.who)))
	return w
}

func (s *site) get(path string) string {
	s.Helper()
	w := s.send(httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusOK {
		s.Fatalf("GET %s: status %d: %s", path, w.Code, w.Body)
	}
	return strings.ReplaceAll(w.Body.String(), "<wbr>", "")
}

// post sends a form given as name, value, name, value and so on.
func (s *site) post(want int, path string, fields ...string) *httptest.ResponseRecorder {
	s.Helper()
	form := url.Values{}
	for i := 0; i < len(fields); i += 2 {
		form.Add(fields[i], fields[i+1])
	}
	w := s.send(formRequest(path, form))
	if w.Code != want {
		s.Fatalf("POST %s: status %d, want %d: %s", path, w.Code, want, w.Body)
	}
	return w
}

var revisionField = regexp.MustCompile(`name="revision" value="(\d+)"`)

// save sends an edit form as a browser does that has just opened it.
func (s *site) save(want int, path string, fields ...string) *httptest.ResponseRecorder {
	s.Helper()
	edit := path
	if strings.HasPrefix(path, "/web/certificates/") {
		edit += "/edit"
	}
	m := revisionField.FindStringSubmatch(s.get(edit))
	if m == nil {
		s.Fatalf("%s has no revision", edit)
	}
	return s.post(want, path, append(fields, "revision", m[1])...)
}

// upload sends a form with files.
func (s *site) upload(want int, path string, files map[string][]byte, fields ...string) *httptest.ResponseRecorder {
	s.Helper()
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	for i := 0; i < len(fields); i += 2 {
		s.must(m.WriteField(fields[i], fields[i+1]))
	}
	for name, content := range files {
		w, err := m.CreateFormFile("files", name)
		s.must(err)
		_, err = w.Write(content)
		s.must(err)
	}
	s.must(m.Close())
	r := httptest.NewRequest(http.MethodPost, path, &b)
	r.Header.Set("Content-Type", m.FormDataContentType())
	w := s.send(r)
	if w.Code != want {
		s.Fatalf("POST %s: status %d, want %d: %s", path, w.Code, want, w.Body)
	}
	return w
}

func (s *site) contains(page string, want ...string) {
	s.Helper()
	for _, x := range want {
		if !strings.Contains(page, x) {
			s.Errorf("the page lacks %q:\n%s", x, page)
		}
	}
}

func (s *site) lacks(page string, unwanted ...string) {
	s.Helper()
	for _, x := range unwanted {
		if strings.Contains(page, x) {
			s.Errorf("the page has %q:\n%s", x, page)
		}
	}
}

var idInPath = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}`)

func (s *site) idIn(w *httptest.ResponseRecorder) string {
	s.Helper()
	id := idInPath.FindString(w.Header().Get("Location"))
	if id == "" {
		s.Fatalf("no ID in the redirect to %q", w.Header().Get("Location"))
	}
	return id
}

const (
	vaultToken = "hvs.stored-token"
	accountKey = "c3RvcmVkLWFjY291bnQta2V5"
	// pfxPassword is one that the API accepts.
	pfxPassword = "a long password for a file"
)

// filled holds one of everything, with secrets in all places that can have them.
type filled struct {
	issuer, profile, zone, destination, cert, version, key string
	secrets                                                []string
}

// path puts the IDs into a route's path.
func (f filled) path(p string) string {
	for prefix, id := range map[string]string{
		"/web/certificates/": f.cert, "/web/issuers/": f.issuer, "/web/profiles/": f.profile, "/web/dns-zones/": f.zone,
		"/web/destinations/": f.destination, "/web/api-keys/": f.key,
	} {
		if strings.HasPrefix(p, prefix) {
			p = strings.Replace(p, "{id}", id, 1)
		}
	}
	return strings.Replace(p, "{version_id}", f.version, 1)
}

// fill creates everything through the forms.
func (s *site) fill() filled {
	s.Helper()
	const created = http.StatusSeeOther
	s.post(created, "/web/issuers", "type", "acme", "name", "ca", "config.directory_url", "https://ca.test/dir", "config.eab_key_id", "kid", "secrets.eab_hmac", accountKey)
	s.post(created, "/web/profiles", "name", "web", "usage", "server", "key_type", "ec256", "name_patterns", "**", "renewal_lead_seconds", "20")
	s.post(created, "/web/dns-zones", "domain", "a.test", "hosted_zone_id", "Z1")
	s.post(created, "/web/destinations", "name", "vault", "config.address", "https://vault.test", "config.mount", "kv", "config.path_template", "{name}",
		"config.auth.method", "token", "secret", vaultToken)
	var f filled
	issuers, err := s.data.ListIssuers(s.Context())
	s.must(err)
	profiles, err := s.data.ListProfiles(s.Context())
	s.must(err)
	zones, err := s.data.ListDNSZones(s.Context())
	s.must(err)
	destinations, err := s.data.ListDestinations(s.Context())
	s.must(err)
	f.issuer, f.profile, f.zone, f.destination = issuers[0].ID.String(), profiles[0].ID.String(), zones[0].ID.String(), destinations[0].ID.String()

	f.cert = s.idIn(s.post(created, "/web/certificates", "name", "site", "domains", "a.test\nb.a.test", "source", "issuer:"+f.issuer, "profile_id", f.profile,
		"challenge_type", "dns-01", "destination_ids", f.destination, "renewal_enabled", "on", "lead_days", "10", "sunset_at", "2099-01-01T00:00", "issue", "on"))
	ca := certtest.CA(s.TB, nil, "Test CA")
	leaf := certtest.Server(s.TB, ca, "a.test", certtest.Names("b.a.test"))
	key := leaf.KeyPEM(s.TB)
	v := &domain.CertificateVersion{
		CertificateID: uuid.MustParse(f.cert), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		LeafPEM: leaf.PEM(), ChainPEM: ca.PEM(), PrivateKeyPEM: key,
	}
	s.must(s.data.InsertCertificateVersion(s.Context(), v))
	f.version = v.ID.String()

	page := s.post(http.StatusOK, "/web/api-keys", "name", "robot", "role", "viewer", "expires_at", "2099-01-01T00:00").Body.String()
	raw := regexp.MustCompile(`ch_[0-9a-f]+\.[^<]+`).FindString(page)
	if raw == "" {
		s.Fatalf("the new key is not shown: %s", page)
	}
	keys, err := s.data.ListCredentials(s.Context())
	s.must(err)
	f.key = keys[0].ID.String()
	_, secret, _ := strings.Cut(raw, ".")
	f.secrets = []string{accountKey, vaultToken, secret, strings.Split(string(key), "\n")[1]}
	return f
}

func ofBuiltinCA(path string) bool {
	for _, s := range []string{"/authorities", "/trust-bundle", "/sign-csr", "/revoke", "/issue"} {
		if strings.Contains(path, s) && !strings.HasPrefix(path, "/web/api-keys") {
			return true
		}
	}
	return false
}

// pages returns every page that can be read, by its path.
func (s *site) pages(f filled) map[string]string {
	s.Helper()
	out := map[string]string{}
	for _, rt := range s.h.routes() {
		// TestCA_pages has those that need a built-in CA.
		if rt.method == http.MethodGet && !strings.HasSuffix(rt.path, "/download") && !ofBuiltinCA(rt.path) {
			out[rt.path] = s.get(f.path(rt.path))
		}
	}
	if len(out) < 20 {
		s.Fatalf("only %d pages", len(out))
	}
	return out
}

func many(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("host-%05d.example.com", i)
	}
	return out
}

// brokenCA is a CA whose server cannot be reached.
type brokenCA struct{ port.Signer }

func (brokenCA) Revoke(context.Context, []byte, port.RevocationReason) error {
	return port.CAError{Unavailable: true, Text: "Vault cannot be reached", Err: errors.New("dial tcp: connection refused")}
}
