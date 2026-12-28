package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// roles says who may use each route: a(dmin), o(perator), v(iewer), c(onsumer). "-" marks public
// routes and "web" those for people who log in. A route missing here fails the tests below.
var roles = map[string]string{
	"GET /health": "-", "* /metrics": "-", "GET /.well-known/acme-challenge/{token}": "-", "GET /crl/{name}": "-", "HEAD /crl/{name}": "-",
	"GET /web/login": "-", "POST /web/login": "-", "POST /web/logout": "-",

	// Which roles may use these is tested in internal/web.
	"GET /web/static/{file}": "-",
	"GET /":                  "web", "GET /web/audit": "web",
	"GET /web/certificates/new": "web", "POST /web/certificates": "web",
	"GET /web/certificates/import": "web", "POST /web/certificates/import": "web",
	"GET /web/certificates/{id}": "web", "POST /web/certificates/{id}": "web", "GET /web/certificates/{id}/edit": "web",
	"POST /web/certificates/{id}/issue": "web", "POST /web/certificates/{id}/deliver": "web", "POST /web/certificates/{id}/csr": "web",
	"GET /web/certificates/{id}/upload": "web", "POST /web/certificates/{id}/upload": "web",
	"GET /web/certificates/{id}/delete": "web", "POST /web/certificates/{id}/delete": "web",
	"GET /web/certificates/{id}/versions/{version_id}/download":    "web",
	"GET /web/certificates/{id}/versions/{version_id}/private-key": "web", "POST /web/certificates/{id}/versions/{version_id}/private-key": "web",
	"GET /web/certificates/{id}/versions/{version_id}/bundle": "web", "POST /web/certificates/{id}/versions/{version_id}/bundle": "web",
	"GET /web/certificates/{id}/versions/{version_id}/pfx": "web", "POST /web/certificates/{id}/versions/{version_id}/pfx": "web",
	"GET /web/certificates/{id}/versions/{version_id}/revoke": "web", "POST /web/certificates/{id}/versions/{version_id}/revoke": "web",
	"GET /web/certificates/{id}/sign-csr": "web", "POST /web/certificates/{id}/sign-csr": "web",
	"GET /web/certificates/{id}/issue":   "web",
	"GET /web/issuers/{id}/trust-bundle": "web", "GET /web/issuers/{id}/authorities/new": "web", "POST /web/issuers/{id}/authorities": "web",
	"GET /web/issuers/{id}/authorities/{authority_id}/csr":         "web",
	"GET /web/issuers/{id}/authorities/{authority_id}/certificate": "web", "POST /web/issuers/{id}/authorities/{authority_id}/certificate": "web",
	"GET /web/issuers/{id}/authorities/{authority_id}/export-root-key": "web", "POST /web/issuers/{id}/authorities/{authority_id}/export-root-key": "web",
	"GET /web/issuers/{id}/authorities/{authority_id}/activate": "web", "POST /web/issuers/{id}/authorities/{authority_id}/activate": "web",
	"GET /web/issuers/{id}/authorities/{authority_id}/revoke": "web", "POST /web/issuers/{id}/authorities/{authority_id}/revoke": "web",
	"GET /web/issuers/{id}/authorities/{authority_id}/delete-root-key": "web", "POST /web/issuers/{id}/authorities/{authority_id}/delete-root-key": "web",
	"GET /web/issuers/{id}/authorities/{authority_id}/delete": "web", "POST /web/issuers/{id}/authorities/{authority_id}/delete": "web",
	"GET /web/api-keys": "web", "POST /web/api-keys": "web",
	"GET /web/api-keys/{id}/revoke": "web", "POST /web/api-keys/{id}/revoke": "web",
	"GET /web/issuers": "web", "POST /web/issuers": "web", "GET /web/issuers/new": "web", "GET /web/issuers/{id}": "web",
	"POST /web/issuers/{id}": "web", "GET /web/issuers/{id}/delete": "web", "POST /web/issuers/{id}/delete": "web",
	"GET /web/profiles": "web", "POST /web/profiles": "web", "GET /web/profiles/new": "web", "GET /web/profiles/{id}": "web",
	"POST /web/profiles/{id}": "web", "GET /web/profiles/{id}/delete": "web", "POST /web/profiles/{id}/delete": "web",
	"GET /web/dns-zones": "web", "POST /web/dns-zones": "web", "GET /web/dns-zones/new": "web", "GET /web/dns-zones/{id}": "web",
	"POST /web/dns-zones/{id}": "web", "GET /web/dns-zones/{id}/delete": "web", "POST /web/dns-zones/{id}/delete": "web",
	"GET /web/destinations": "web", "POST /web/destinations": "web", "GET /web/destinations/new": "web", "GET /web/destinations/{id}": "web",
	"POST /web/destinations/{id}": "web", "GET /web/destinations/{id}/delete": "web", "POST /web/destinations/{id}/delete": "web",
	"POST /web/destinations/{id}/retry": "web",

	"GET /api/v1/stats": "aov",

	"GET /api/v1/certificates": "aovc", "POST /api/v1/certificates": "ao",
	"GET /api/v1/version":           "aovc",
	"GET /api/v1/certificates/{id}": "aovc", "PATCH /api/v1/certificates/{id}": "ao", "DELETE /api/v1/certificates/{id}": "ao",
	"POST /api/v1/certificates/{id}/issue": "ao", "POST /api/v1/certificates/{id}/renew": "ao", "POST /api/v1/certificates/{id}/csr": "ao",
	"GET /api/v1/certificates/{id}/jobs": "aovc", "GET /api/v1/certificates/{id}/deliveries": "aovc",
	"POST /api/v1/certificates/{id}/deliver": "ao",
	"GET /api/v1/certificates/{id}/versions": "aovc", "GET /api/v1/certificates/{id}/versions/{version_id}": "aovc",
	"GET /api/v1/certificates/{id}/versions/{version_id}/private-key": "ac",
	"GET /api/v1/certificates/{id}/versions/{version_id}/bundle.pem":  "aovc", "POST /api/v1/certificates/{id}/versions/{version_id}/pfx": "ac",
	"GET /api/v1/jobs/{id}":            "aovc",
	"POST /api/v1/certificates/import": "ao", "POST /api/v1/certificates/{id}/versions": "ao",

	"GET /api/v1/consumers": "aov", "POST /api/v1/consumers": "a",
	"GET /api/v1/consumers/{id}": "aov", "PATCH /api/v1/consumers/{id}": "a", "DELETE /api/v1/consumers/{id}": "a",
	"GET /api/v1/profiles": "aov", "POST /api/v1/profiles": "a",
	"GET /api/v1/profiles/{id}": "aov", "PATCH /api/v1/profiles/{id}": "a", "DELETE /api/v1/profiles/{id}": "a",
	"GET /api/v1/issuers": "aov", "POST /api/v1/issuers": "a",
	"GET /api/v1/issuers/{id}": "aov", "PATCH /api/v1/issuers/{id}": "a", "DELETE /api/v1/issuers/{id}": "a",
	"GET /api/v1/issuers/{id}/authorities": "aov", "POST /api/v1/issuers/{id}/authorities": "a",
	"GET /api/v1/issuers/{id}/authorities/{authority_id}": "aov", "DELETE /api/v1/issuers/{id}/authorities/{authority_id}": "a",
	"POST /api/v1/issuers/{id}/authorities/{authority_id}/certificate": "a", "POST /api/v1/issuers/{id}/authorities/{authority_id}/activate": "a",
	"POST /api/v1/issuers/{id}/authorities/{authority_id}/revoke": "a", "POST /api/v1/issuers/{id}/authorities/{authority_id}/root-key": "a",
	"DELETE /api/v1/issuers/{id}/authorities/{authority_id}/root-key": "a",
	"GET /api/v1/issuers/{id}/trust-bundle":                           "aovc", "GET /api/v1/issuers/{id}/issued": "aov",
	"POST /api/v1/issuers/{id}/revoke": "ao", "POST /api/v1/issuers/{id}/renew-certificates": "ao",
	"POST /api/v1/certificates/{id}/versions/{version_id}/revoke": "ao", "POST /api/v1/certificates/{id}/sign-csr": "aoc",
	"GET /api/v1/dns-zones": "aov", "POST /api/v1/dns-zones": "a",
	"GET /api/v1/dns-zones/{id}": "aov", "PATCH /api/v1/dns-zones/{id}": "a", "DELETE /api/v1/dns-zones/{id}": "a",
	"GET /api/v1/destinations": "aov", "POST /api/v1/destinations": "a",
	"GET /api/v1/destinations/{id}": "aov", "PATCH /api/v1/destinations/{id}": "a", "DELETE /api/v1/destinations/{id}": "a",

	"GET /api/v1/credentials": "a", "POST /api/v1/credentials": "a",
	"GET /api/v1/credentials/{id}": "a", "POST /api/v1/credentials/{id}/revoke": "a", "DELETE /api/v1/credentials/{id}": "a",
	"GET /api/v1/tenants": "a", "POST /api/v1/tenants": "a", "POST /api/v1/tenants/{id}/credentials": "a",
	"GET /api/v1/tenants/{id}/dns-zones": "a", "POST /api/v1/tenants/{id}/dns-zones": "a",
	"GET /api/v1/tenants/{id}/dns-zones/{zone_id}": "a", "PATCH /api/v1/tenants/{id}/dns-zones/{zone_id}": "a",
	"DELETE /api/v1/tenants/{id}/dns-zones/{zone_id}": "a",
}

// checkOnce remembers valid keys, because checking one is slow on purpose.
type checkOnce struct {
	*sqlstore.Store
	known map[string]*domain.Principal
}

func (c checkOnce) ValidateCredential(ctx context.Context, raw string) (*domain.Principal, error) {
	if p := c.known[raw]; p != nil {
		return p, nil
	}
	p, err := c.Store.ValidateCredential(ctx, raw)
	c.known[raw] = p
	return p, err
}

type accessFixture struct {
	t  *testing.T
	st *sqlstore.Store
	r  chi.Router
	*documented
}

func newAccessFixture(t *testing.T) *accessFixture {
	return newAccessFixtureWith(t, func(d AppData) AppData { return d })
}

// newAccessFixtureWith lets wrap change how the data is reached.
func newAccessFixtureWith(t *testing.T, wrap func(AppData) AppData) *accessFixture {
	cfg, st, cleanup := testAppDeps(t)
	t.Cleanup(cleanup)
	issuers := newIssuers(cfg.ACME, st)
	issuers.signers[domain.IssuerBuiltin] = newCA(cfg, st).Signer
	data := wrap(checkOnce{st, map[string]*domain.Principal{}})
	log := &audit.Logger{Repo: st}
	if repo, ok := data.(port.AuditRepository); ok {
		log.Repo = repo
	}
	r := newRouter(cfg, data, log, &acmesvc.Service{Store: st, Signer: issuers.signer, Audit: log}, delivery.New(st, nil, clock.Real{}, true), renewal.NewPolicy(cfg.ACME))
	return &accessFixture{t, st, r, newDocumented(t, r)}
}

// routes returns every route of the running program, and fails on one that is not in the table.
func (f *accessFixture) routes() []string {
	f.t.Helper()
	found := map[string]bool{}
	err := chi.Walk(f.r, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if path == "/metrics" {
			method = "*"
		}
		found[method+" "+strings.ReplaceAll(path, "/*/", "/")] = true // chi reports mounts as a segment
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	for r := range found {
		if roles[r] == "" {
			f.t.Errorf("route %q is new: say in the table who may use it", r)
		}
	}
	for r := range roles {
		if !found[r] && r != "POST /web/logout" { // absent without logins
			f.t.Errorf("route %q no longer exists", r)
		}
	}
	return slices.Sorted(maps.Keys(found))
}

func (f *accessFixture) key(tenant domain.TenantID, role domain.Role, consumer *uuid.UUID) string {
	f.t.Helper()
	key, err := f.st.Tenant(tenant).CreateCredential(f.t.Context(), &domain.Credential{
		Name: string(role), Role: role, ConsumerID: consumer, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return key
}

func (f *accessFixture) do(key, route, body string) *httptest.ResponseRecorder {
	return f.send(key, route, body, nil)
}

func (f *accessFixture) send(key, route, body string, header http.Header) *httptest.ResponseRecorder {
	method, path, _ := strings.Cut(route, " ")
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	maps.Copy(req.Header, header)
	req.Header.Set("X-API-Key", key)
	if strings.HasPrefix(path, "/web/") {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)
	return w
}

// webForms holds a form for each web route that creates something, with the API's list of such things.
func webForms(t *testing.T) map[string]struct{ list, form string } {
	return map[string]struct{ list, form string }{
		"POST /web/certificates":        {"/certificates", "source=manual&domains=a.test"},
		"POST /web/certificates/import": {"/certificates", "pem=" + url.QueryEscape(selfSigned(t))},
		"POST /web/api-keys":            {"/credentials", "role=viewer&expires_at=2099-01-01T00:00"},
		"POST /web/issuers":             {"/issuers", "type=acme&config.directory_url=https://ca.test/dir"},
		"POST /web/profiles":            {"/profiles", "usage=server&key_type=ec256&name_patterns=**"},
		"POST /web/dns-zones":           {"/dns-zones", "domain=from-web.test&hosted_zone_id=Z1"},
		"POST /web/destinations": {"/destinations", "config.address=https://vault.test&config.mount=kv&config.path_template={name}" +
			"&config.auth.method=token&secret=t"},
	}
}

func selfSigned(t *testing.T) string {
	t.Helper()
	_, der := selfSignedPair(t)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func selfSignedPair(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"b.test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

func (f *accessFixture) create(key, path, body string) string {
	f.t.Helper()
	w := f.do(key, "POST /api/v1"+path, body)
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusCreated {
		f.t.Fatalf("create %s: %d %s", path, w.Code, w.Body)
	}
	return out.ID
}

// objects holds one of everything, by the route prefix that serves it.
type objects struct {
	key    string
	ids    map[string]string
	bodies map[string]string // what each was created from
}

func (o objects) fill(route string) string {
	method, path, _ := strings.Cut(route, " ")
	if rest, ok := strings.CutPrefix(path, "/api/v1/issuers/{id}/"); ok {
		path = "/api/v1/issuers/" + o.ids["builtin"] + "/" + rest
	}
	if strings.HasSuffix(path, "{version_id}/revoke") {
		path = strings.Replace(path, "{version_id}", o.ids["internal-version"], 1)
	}
	if strings.HasSuffix(path, "/sign-csr") || strings.HasSuffix(path, "/revoke") {
		path = strings.Replace(path, "/certificates/{id}", "/certificates/"+o.ids["internal"], 1)
	}
	for prefix, id := range o.ids {
		if strings.HasPrefix(path, prefix+"/{id}") {
			path = strings.Replace(path, "{id}", id, 1)
		}
	}
	return method + " " + strings.NewReplacer("{version_id}", o.ids["version"], "{zone_id}", o.ids["/api/v1/dns-zones"], "{authority_id}", o.ids["authority"]).Replace(path)
}

// populate creates one of everything in a tenant, the certificate belonging to the consumer.
func (f *accessFixture) populate(tenant domain.TenantID, name string) objects {
	f.t.Helper()
	ctx, st := f.t.Context(), f.st.Tenant(tenant)
	o := objects{key: f.key(tenant, domain.RoleAdmin, nil), ids: map[string]string{}, bodies: map[string]string{}}
	add := func(path, body string) string {
		o.bodies["/api/v1"+path] = body
		o.ids["/api/v1"+path] = f.create(o.key, path, body)
		return o.ids["/api/v1"+path]
	}
	profile := add("/profiles", `{"name":"`+name+`","usage":"server","key_type":"ec256","name_patterns":["**"]}`)
	issuer := add("/issuers", `{"name":"`+name+`","type":"acme","config":{"directory_url":"https://ca.test/dir"}}`)
	o.ids["builtin"] = f.create(o.key, "/issuers", `{"name":"`+name+`-ca","type":"builtin","config":{}}`)
	o.ids["authority"] = f.create(o.key, "/issuers/"+o.ids["builtin"]+"/authorities", `{"method":"generate","subject":{"common_name":"`+name+`"},"activate":true}`)
	zone := `{"provider":"route53","domain":"` + name + `.test","hosted_zone_id":"Z1"}`
	o.bodies["/api/v1/dns-zones"] = zone
	o.ids["/api/v1/dns-zones"] = f.create(f.key(domain.DefaultTenant, domain.RoleAdmin, nil), "/tenants/"+string(tenant)+"/dns-zones", zone)
	dest := add("/destinations", `{"name":"`+name+`","type":"vault_kv","config":{"address":"https://vault.test","mount":"kv",`+
		`"path_template":"{name}","auth":{"method":"token"}},"secrets":{"token":"t"}}`)
	consumer := add("/consumers", `{"name":"`+name+`","name_patterns":["**"],"profile_ids":["`+profile+`"],"issuer_ids":["`+issuer+`","`+o.ids["builtin"]+`"]}`)
	add("/credentials", `{"name":"`+name+`","role":"consumer","consumer_id":"`+consumer+`","expires_at":"2099-01-01T00:00:00Z"}`)
	cert := add("/certificates", `{"name":"`+name+`","provider_kind":"acme","acme_provider":"letsencrypt","domains":["a.test"],"consumer_id":"`+consumer+
		`","profile_id":"`+profile+`","destination_ids":["`+dest+`"]}`)

	o.ids["internal"] = f.create(o.key, "/certificates", `{"name":"`+name+`-internal","issuer_id":"`+o.ids["builtin"]+`","domains":["a.test"],"consumer_id":"`+consumer+`"}`)
	o.ids["internal-version"] = f.create(o.key, "/certificates/"+o.ids["internal"]+"/sign-csr", csrBody(f.t))
	o.bodies["/api/v1/certificates/import"] = `{"files":[{"name":"a","content":""}],"consumer_id":"` + consumer + `"}`

	certID, now := uuid.MustParse(cert), time.Now()
	v := &domain.CertificateVersion{ProviderKind: domain.ProviderKindACME, CertificateID: certID, NotBefore: now, NotAfter: now.Add(time.Hour)}
	v.LeafPEM, v.PrivateKeyPEM = keyPair(f.t)
	j := &domain.Job{Kind: domain.JobCertIssue, SubjectID: certID, MaxAttempts: 1, RunAt: now, RequestedBy: "x"}
	for _, err := range []error{
		st.InsertCertificateVersion(ctx, v), st.EnqueueJob(ctx, j),
		st.SaveDelivery(ctx, &domain.Delivery{VersionID: v.ID, DestinationID: uuid.MustParse(dest), State: domain.DeliverySuperseded}),
	} {
		if err != nil {
			f.t.Fatal(err)
		}
	}
	o.ids["version"], o.ids["/api/v1/jobs"] = v.ID.String(), j.ID.String()
	o.ids["/api/v1/tenants"], o.ids["/web/api-keys"] = string(tenant), o.ids["/api/v1/credentials"]
	for _, kind := range []string{"certificates", "issuers", "profiles", "dns-zones", "destinations"} {
		o.ids["/web/"+kind] = o.ids["/api/v1/"+kind]
	}
	return o
}

func (f *accessFixture) tenant(name string) domain.TenantID {
	f.t.Helper()
	t := &domain.Tenant{Name: name}
	if err := f.st.CreateTenant(f.t.Context(), t); err != nil {
		f.t.Fatal(err)
	}
	return t.ID
}

func bodyFor(route string) string {
	if strings.HasPrefix(route, "PATCH ") || strings.HasPrefix(route, "POST /api/v1/tenants") {
		return "{}"
	}
	if strings.HasSuffix(route, "/revoke") && !strings.Contains(route, "/credentials/") {
		return `{"reason":"superseded"}`
	}
	if strings.HasSuffix(route, "/pfx") || strings.HasSuffix(route, "/root-key") && strings.HasPrefix(route, "POST") {
		return `{"password":"a long enough password"}`
	}
	return ""
}

// Every route is tried by the administrator of another tenant, or by a web user, who works in the
// default tenant.
func TestAccess_tenantsAreIsolated(t *testing.T) {
	f := newAccessFixture(t)
	a := f.populate(f.tenant("a"), "a")
	b := f.key(f.tenant("b"), domain.RoleAdmin, nil)
	csr := csrBody(t)
	body := func(route string) string {
		if strings.HasSuffix(route, "/sign-csr") {
			return csr
		}
		return bodyFor(route)
	}
	home, forms := f.key(domain.DefaultTenant, domain.RoleAdmin, nil), webForms(t)
	leaks := func(route, body string) {
		t.Helper()
		for prefix, id := range a.ids {
			if route == "GET /web/audit" && (prefix == "/api/v1/tenants" || strings.HasSuffix(prefix, "/dns-zones")) {
				continue // the default tenant's own events say that it created these for a
			}
			if strings.Contains(body, id) {
				t.Errorf("%s reveals an ID of tenant a: %s", route, body)
			}
		}
	}
	routes := f.routes()
	for _, route := range routes {
		filled := a.fill(route)
		switch {
		case roles[route] == "-":
		case strings.Contains(route, "{"):
			if strings.Contains(filled, "{") {
				t.Errorf("%s: the test has no object for this route", route)
				continue
			}
			if w := f.do(b, filled, body(route)); w.Code != http.StatusNotFound {
				t.Errorf("%s: status %d: %s", route, w.Code, w.Body)
			}
		case strings.HasPrefix(route, "GET "):
			w := f.do(b, route, "")
			if w.Code != http.StatusOK && route != "GET /api/v1/tenants" {
				t.Errorf("%s: status %d", route, w.Code)
			}
			leaks(route, w.Body.String())
		case strings.HasPrefix(route, "POST /api/v1/"):
			// Where a's body refers to a's objects it must be refused. The others may be used again,
			// since names are taken only within a tenant.
			body := a.bodies[strings.TrimPrefix(route, "POST ")]
			want := http.StatusCreated
			if strings.Contains(body, `_id`) && !strings.Contains(body, "hosted_zone_id") {
				want = http.StatusBadRequest
			}
			if route == "POST /api/v1/tenants" {
				body, want = `{"name":"c"}`, http.StatusNotFound
			}
			if route == "POST /api/v1/dns-zones" {
				want = http.StatusForbidden
			}
			if body == "" {
				t.Errorf("%s: the test has no body for this route", route)
				continue
			}
			w := f.do(b, route, body)
			if w.Code != want {
				t.Errorf("%s: status %d, want %d: %s", route, w.Code, want, w.Body)
			}
		case forms[route].list != "":
			// The web user is in the default tenant, whatever the form or the key says.
			name := "from-web"
			if strings.HasSuffix(route, "/import") {
				name = "from-import"
			}
			w := f.do(a.key, route, forms[route].form+"&name="+name+"&tenant_id="+a.ids["/api/v1/tenants"])
			if w.Code >= 400 {
				t.Errorf("%s: status %d: %s", route, w.Code, w.Body)
			}
			for key, want := range map[string]bool{home: true, a.key: false} {
				if got := strings.Contains(f.do(key, "GET /api/v1"+forms[route].list, "").Body.String(), `"`+name); got != want {
					t.Errorf("%s: found with the key of the default tenant %v: %v", route, key == home, got)
				}
			}
		default:
			t.Errorf("%s: the test does not cover this route", route)
		}
	}

	// An object of one's own must not refer to another tenant's either.
	own := f.populate(f.tenant("c"), "c")
	for path, fields := range map[string]map[string]string{
		"/api/v1/certificates": {"consumer_id": "/api/v1/consumers", "profile_id": "/api/v1/profiles", "issuer_id": "/api/v1/issuers", "destination_ids": "/api/v1/destinations"},
		"/api/v1/consumers":    {"profile_ids": "/api/v1/profiles", "issuer_ids": "/api/v1/issuers"},
	} {
		for field, other := range fields {
			value := `"` + a.ids[other] + `"`
			if strings.HasSuffix(field, "s") {
				value = "[" + value + "]"
			}
			body := `"` + field + `":` + value
			if field == "issuer_id" {
				body += `,"consumer_id":null` // whose policy would refuse it first
			}
			w := f.do(own.key, "PATCH "+path+"/"+own.ids[path], "{"+body+"}")
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bad_reference") {
				t.Errorf("PATCH %s, %s: status %d: %s", path, field, w.Code, w.Body)
			}
		}
	}
	// The same requests reach the objects when their owner sends them.
	slices.SortStableFunc(routes, func(x, y string) int { // deletions last
		return bytes.Compare([]byte{btoi(strings.HasPrefix(x, "DELETE"))}, []byte{btoi(strings.HasPrefix(y, "DELETE"))})
	})
	for _, route := range routes {
		if !strings.Contains(route, "{") || !strings.Contains(roles[route], "a") || strings.Contains(route, "/tenants/") {
			continue
		}
		if w := f.do(a.key, a.fill(route), body(route)); w.Code == http.StatusNotFound || w.Code >= 500 {
			t.Errorf("owner, %s: status %d: %s", route, w.Code, w.Body)
		}
	}
}

// csrBody has a CSR for a new key and a name that no certificate here has.
func csrBody(t *testing.T) string {
	t.Helper()
	csr, _, err := crypto.GenerateCSR(&domain.Certificate{Domains: []string{"ignored.test"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]string{"csr": string(csr)})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func btoi(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func TestAccess_roles(t *testing.T) {
	f := newAccessFixture(t)
	consumer := &domain.Consumer{Name: "c", NamePatterns: []string{"**"}}
	if err := f.st.Tenant(domain.DefaultTenant).CreateConsumer(t.Context(), consumer); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{
		"a": f.key(domain.DefaultTenant, domain.RoleAdmin, nil), "o": f.key(domain.DefaultTenant, domain.RoleOperator, nil),
		"v": f.key(domain.DefaultTenant, domain.RoleViewer, nil), "c": f.key(domain.DefaultTenant, domain.RoleConsumer, &consumer.ID),
	}
	for _, route := range f.routes() {
		if !strings.Contains(route, "/api/") {
			continue
		}
		filled := strings.NewReplacer("{id}", uuid.NewString(), "{version_id}", uuid.NewString(), "{zone_id}", uuid.NewString(), "{authority_id}", uuid.NewString()).Replace(route)
		if w := f.do("", filled, ""); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a key: %d", route, w.Code)
		}
		for role, key := range keys {
			allowed := strings.Contains(roles[route], role)
			if w := f.do(key, filled, bodyFor(route)); (w.Code == http.StatusForbidden) == allowed || w.Code == http.StatusUnauthorized {
				t.Errorf("%s as %q: status %d", route, role, w.Code)
			}
		}
	}
}

func TestAccess_consumerSeesOnlyItsCertificates(t *testing.T) {
	f := newAccessFixture(t)
	tenant := f.tenant("a")
	own, other := f.populate(tenant, "own"), f.populate(tenant, "other")
	id := uuid.MustParse(own.ids["/api/v1/consumers"])
	key := f.key(tenant, domain.RoleConsumer, &id)
	for _, route := range f.routes() {
		if !strings.Contains(roles[route], "c") || !strings.Contains(route, "{") {
			continue
		}
		body, want := bodyFor(route), http.StatusOK
		if strings.HasSuffix(route, "/sign-csr") {
			body, want = csrBody(t), http.StatusCreated
		}
		if w := f.do(key, own.fill(route), body); w.Code != want {
			t.Errorf("own, %s: status %d: %s", route, w.Code, w.Body)
		}
		if w := f.do(key, other.fill(route), body); w.Code != http.StatusNotFound {
			t.Errorf("other's, %s: status %d: %s", route, w.Code, w.Body)
		}
	}
	list := f.do(key, "GET /api/v1/certificates", "").Body.String()
	if !strings.Contains(list, own.ids["/api/v1/certificates"]) || strings.Contains(list, other.ids["/api/v1/certificates"]) {
		t.Errorf("list: %s", list)
	}

	// An operator cannot read keys, and so must not be able to hand them to a consumer.
	move := `{"consumer_id":"` + own.ids["/api/v1/consumers"] + `","profile_id":null}`
	route := "PATCH /api/v1/certificates/" + other.ids["/api/v1/certificates"]
	if w := f.do(f.key(tenant, domain.RoleOperator, nil), route, move); w.Code != http.StatusForbidden {
		t.Errorf("operator moved a certificate: %d", w.Code)
	}
	if w := f.do(own.key, route, move); w.Code != http.StatusOK {
		t.Errorf("admin: %d %s", w.Code, w.Body)
	}
}

func TestAccess_newTenantAdministrator(t *testing.T) {
	f := newAccessFixture(t)
	admin := f.key(domain.DefaultTenant, domain.RoleAdmin, nil)
	id := f.create(admin, "/tenants", `{"name":"team"}`)
	w := f.do(admin, "POST /api/v1/tenants/"+id+"/credentials", `{"name":"boss","expires_at":"2099-01-01T00:00:00Z"}`)
	var out struct{ Key, Role string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusCreated || out.Role != "admin" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	p, err := f.st.ValidateCredential(t.Context(), out.Key)
	if err != nil || p.TenantID != domain.TenantID(id) {
		t.Fatalf("%+v %v", p, err)
	}
	f.create(out.Key, "/certificates", `{"name":"x","provider_kind":"manual","domains":["x.test"]}`)
	if list := f.do(admin, "GET /api/v1/certificates", "").Body.String(); strings.TrimSpace(list) != "[]" {
		t.Fatalf("default tenant sees %s", list)
	}
}

func TestAccess_zonesAreChosenByTheDefaultTenant(t *testing.T) {
	f := newAccessFixture(t)
	admin := f.key(domain.DefaultTenant, domain.RoleAdmin, nil)
	team, other := f.tenant("team"), f.tenant("other")
	own := f.key(team, domain.RoleAdmin, nil)
	const zone = `{"provider":"route53","domain":"team.test","hosted_zone_id":"Z1","role_arn":"arn:aws:iam::123456789012:role/dns"}`
	expect := func(key, route, body string, status int, text string) string {
		t.Helper()
		w := f.do(key, route, body)
		if w.Code != status || !strings.Contains(w.Body.String(), text) {
			t.Fatalf("%s: status %d, want %d with %q: %s", route, w.Code, status, text, w.Body)
		}
		return w.Body.String()
	}
	base := "/api/v1/tenants/" + string(team) + "/dns-zones"
	expect(own, "POST /api/v1/dns-zones", zone, http.StatusForbidden, "administrator of the default tenant")
	id := f.create(admin, "/tenants/"+string(team)+"/dns-zones", zone)
	expect(own, "PATCH /api/v1/dns-zones/"+id, `{"hosted_zone_id":"Z2"}`, http.StatusForbidden, "administrator of the default tenant")
	expect(own, "GET /api/v1/dns-zones/"+id, "", http.StatusOK, `"hosted_zone_id":"Z1"`)
	expect(own, "GET "+base, "", http.StatusNotFound, "not_found")
	expect(admin, "GET "+base, "", http.StatusOK, id)
	expect(admin, "PATCH "+base+"/"+id, `{"hosted_zone_id":"Z3"}`, http.StatusOK, `"hosted_zone_id":"Z3"`)
	expect(admin, "GET "+base+"/"+id, "", http.StatusOK, `"hosted_zone_id":"Z3"`)
	// The zone is in no other tenant, not even the administrator's own.
	expect(admin, "GET /api/v1/dns-zones", "", http.StatusOK, "[]")
	expect(admin, "GET /api/v1/tenants/"+string(other)+"/dns-zones", "", http.StatusOK, "[]")
	expect(admin, "DELETE /api/v1/tenants/"+string(other)+"/dns-zones/"+id, "", http.StatusNotFound, "")
	expect(admin, "POST /api/v1/tenants/none/dns-zones", zone, http.StatusNotFound, "")
	expect(own, "DELETE /api/v1/dns-zones/"+id, "", http.StatusNoContent, "")
	second := f.create(admin, "/tenants/"+string(team)+"/dns-zones", zone)
	expect(admin, "DELETE "+base+"/"+second, "", http.StatusNoContent, "")

	for tenant, want := range map[domain.TenantID]int{team: 5, domain.DefaultTenant: 4} { // the tenant deleted one itself
		events, err := f.st.ListRecent(t.Context(), tenant, 100)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range events {
			if e.ResourceType == "dns_zone" {
				n++
			}
		}
		if n != want {
			t.Errorf("%d audit events in tenant %s, want %d", n, tenant, want)
		}
	}
}
