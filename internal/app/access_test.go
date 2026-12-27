package app

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// roles says who may use each route: a(dmin), o(perator), v(iewer), c(onsumer). "-" marks public
// routes and "web" those for people who log in. A route missing here fails the tests below.
var roles = map[string]string{
	"GET /health": "-", "* /metrics": "-", "GET /.well-known/acme-challenge/{token}": "-",
	"GET /web/login": "-", "POST /web/login": "-", "POST /web/logout": "-",

	"GET /": "web", "POST /web/certificates": "web", "GET /web/api-keys": "web", "POST /web/api-keys": "web",
	"POST /web/api-keys/{id}/revoke": "web",

	"GET /api/v1/stats": "aov",

	"GET /api/v1/certificates": "aovc", "POST /api/v1/certificates": "ao",
	"GET /api/v1/certificates/{id}": "aovc", "PATCH /api/v1/certificates/{id}": "ao", "DELETE /api/v1/certificates/{id}": "ao",
	"POST /api/v1/certificates/{id}/issue": "ao", "POST /api/v1/certificates/{id}/renew": "ao", "POST /api/v1/certificates/{id}/csr": "ao",
	"GET /api/v1/certificates/{id}/jobs": "aovc", "GET /api/v1/certificates/{id}/deliveries": "aovc",
	"POST /api/v1/certificates/{id}/deliver": "ao",
	"GET /api/v1/certificates/{id}/versions": "aovc", "GET /api/v1/certificates/{id}/versions/{version_id}": "aovc",
	"GET /api/v1/certificates/{id}/versions/{version_id}/private-key": "ac",
	"GET /api/v1/jobs/{id}":            "aovc",
	"POST /api/v1/certificates/import": "ao", "POST /api/v1/certificates/{id}/versions": "ao",

	"GET /api/v1/consumers": "aov", "POST /api/v1/consumers": "a",
	"GET /api/v1/consumers/{id}": "aov", "PATCH /api/v1/consumers/{id}": "a", "DELETE /api/v1/consumers/{id}": "a",
	"GET /api/v1/profiles": "aov", "POST /api/v1/profiles": "a",
	"GET /api/v1/profiles/{id}": "aov", "PATCH /api/v1/profiles/{id}": "a", "DELETE /api/v1/profiles/{id}": "a",
	"GET /api/v1/issuers": "aov", "POST /api/v1/issuers": "a",
	"GET /api/v1/issuers/{id}": "aov", "PATCH /api/v1/issuers/{id}": "a", "DELETE /api/v1/issuers/{id}": "a",
	"GET /api/v1/dns-zones": "aov", "POST /api/v1/dns-zones": "a",
	"GET /api/v1/dns-zones/{id}": "aov", "PATCH /api/v1/dns-zones/{id}": "a", "DELETE /api/v1/dns-zones/{id}": "a",
	"GET /api/v1/destinations": "aov", "POST /api/v1/destinations": "a",
	"GET /api/v1/destinations/{id}": "aov", "PATCH /api/v1/destinations/{id}": "a", "DELETE /api/v1/destinations/{id}": "a",

	"GET /api/v1/credentials": "a", "POST /api/v1/credentials": "a",
	"POST /api/v1/credentials/{id}/revoke": "a", "DELETE /api/v1/credentials/{id}": "a",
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
}

func newAccessFixture(t *testing.T) *accessFixture {
	cfg, st, cleanup := testAppDeps(t)
	t.Cleanup(cleanup)
	return &accessFixture{t, st, newRouter(cfg, checkOnce{st, map[string]*domain.Principal{}}, &audit.Logger{Repo: st}, &acmesvc.Service{Store: st}, delivery.New(st, nil, clock.Real{}, true), renewal.NewPolicy(cfg.ACME))}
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
	method, path, _ := strings.Cut(route, " ")
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	if strings.HasPrefix(path, "/web/") {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	return w
}

// has reports whether the tenant has the object that a web form creates.
func (f *accessFixture) has(tenant domain.TenantID, route, name string) bool {
	f.t.Helper()
	st := f.st.Tenant(tenant)
	if strings.HasSuffix(route, "/certificates") {
		list, err := st.ListCertificates(f.t.Context())
		if err != nil {
			f.t.Fatal(err)
		}
		return slices.ContainsFunc(list, func(c domain.Certificate) bool { return c.Name == name })
	}
	list, err := st.ListCredentials(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	return slices.ContainsFunc(list, func(c domain.Credential) bool { return c.Name == name })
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
	for prefix, id := range o.ids {
		if strings.HasPrefix(path, prefix+"/{id}") {
			path = strings.Replace(path, "{id}", id, 1)
		}
	}
	return method + " " + strings.NewReplacer("{version_id}", o.ids["version"], "{zone_id}", o.ids["/api/v1/dns-zones"]).Replace(path)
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
	zone := `{"provider":"route53","domain":"` + name + `.test","hosted_zone_id":"Z1"}`
	o.bodies["/api/v1/dns-zones"] = zone
	o.ids["/api/v1/dns-zones"] = f.create(f.key(domain.DefaultTenant, domain.RoleAdmin, nil), "/tenants/"+string(tenant)+"/dns-zones", zone)
	dest := add("/destinations", `{"name":"`+name+`","type":"vault_kv","config":{"address":"https://vault.test","mount":"kv",`+
		`"path_template":"{name}","auth":{"method":"token"}},"secrets":{"token":"t"}}`)
	consumer := add("/consumers", `{"name":"`+name+`","name_patterns":["**"],"profile_ids":["`+profile+`"],"issuer_ids":["`+issuer+`"]}`)
	add("/credentials", `{"name":"`+name+`","role":"consumer","consumer_id":"`+consumer+`","expires_at":"2099-01-01T00:00:00Z"}`)
	cert := add("/certificates", `{"name":"`+name+`","provider_kind":"acme","acme_provider":"letsencrypt","domains":["a.test"],"consumer_id":"`+consumer+
		`","profile_id":"`+profile+`","destination_ids":["`+dest+`"]}`)

	o.bodies["/api/v1/certificates/import"] = `{"files":[{"name":"a","content":""}],"consumer_id":"` + consumer + `"}`

	certID, now := uuid.MustParse(cert), time.Now()
	v := &domain.CertificateVersion{CertificateID: certID, NotBefore: now, NotAfter: now.Add(time.Hour), PrivateKeyPEM: []byte("key-of-" + name)}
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
	return ""
}

// Every route is tried by the administrator of another tenant, or by a web user, who works in the
// default tenant.
func TestAccess_tenantsAreIsolated(t *testing.T) {
	f := newAccessFixture(t)
	a := f.populate(f.tenant("a"), "a")
	b := f.key(f.tenant("b"), domain.RoleAdmin, nil)
	leaks := func(route, body string) {
		t.Helper()
		for _, id := range a.ids {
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
			if w := f.do(b, filled, bodyFor(route)); w.Code != http.StatusNotFound {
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
		case route == "POST /web/certificates" || route == "POST /web/api-keys":
			// The web user is in the default tenant, whatever the form or the key says.
			form := "name=from-web&role=viewer&expires_at=2099-01-01&provider_kind=manual&domains=a.test&tenant_id=" + a.ids["/api/v1/tenants"]
			if w := f.do(a.key, route, form); w.Code >= 400 {
				t.Errorf("%s: status %d: %s", route, w.Code, w.Body)
			}
			for tenant, want := range map[domain.TenantID]bool{domain.DefaultTenant: true, domain.TenantID(a.ids["/api/v1/tenants"]): false} {
				if got := f.has(tenant, route, "from-web"); got != want {
					t.Errorf("%s: created in tenant %s: %v", route, tenant, got)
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
		if w := f.do(a.key, a.fill(route), bodyFor(route)); w.Code == http.StatusNotFound || w.Code >= 500 {
			t.Errorf("owner, %s: status %d: %s", route, w.Code, w.Body)
		}
	}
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
		filled := strings.NewReplacer("{id}", uuid.NewString(), "{version_id}", uuid.NewString(), "{zone_id}", uuid.NewString()).Replace(route)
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
		if w := f.do(key, own.fill(route), ""); w.Code != http.StatusOK {
			t.Errorf("own, %s: status %d: %s", route, w.Code, w.Body)
		}
		if w := f.do(key, other.fill(route), ""); w.Code != http.StatusNotFound {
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
