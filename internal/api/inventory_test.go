package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

type client struct {
	t   *testing.T
	srv *httptest.Server
	// seen collects every response, to search for secrets.
	seen *strings.Builder
}

func newClient(t *testing.T) (client, *sqlstore.Store) {
	st := apiTestStore(t)
	return client{t, serve(t, st), &strings.Builder{}}, st
}

type object = map[string]any

// do sends a request and returns the response body; a JSON object also comes decoded.
func (c client) do(method, path, body string, want int) (object, string) {
	c.t.Helper()
	req, err := http.NewRequest(method, c.srv.URL+path, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	c.seen.Write(b)
	if res.StatusCode != want {
		c.t.Fatalf("%s %s %s: status %d, want %d: %s", method, path, body, res.StatusCode, want, b)
	}
	var out object
	_ = json.Unmarshal(b, &out)
	if want >= 400 {
		e, _ := out["error"].(object)
		if e["code"] == nil || e["message"] == nil {
			c.t.Fatalf("%s %s: error has another form: %s", method, path, b)
		}
	}
	return out, string(b)
}

func (c client) create(path, body string) string {
	c.t.Helper()
	o, _ := c.do("POST", path, body, http.StatusCreated)
	return o["id"].(string)
}

const (
	testVault = `{"name":"vault","type":"vault_kv","config":{"address":"https://vault.test","mount":"kv","path_template":"certs/{name}",` +
		`"auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"hush-1"}}`
	testIssuer = `{"name":"le","type":"acme","config":{"directory_url":"https://ca.test/dir","eab_key_id":"k"},"secrets":{"eab_hmac":"aHVzaC0y"}}`
)

func manualCert(name, extra string) string {
	return `{"name":"` + name + `","provider_kind":"manual","domains":["a.test"]` + extra + `}`
}

func TestAPI_secretsAreWriteOnly(t *testing.T) {
	c, st := newClient(t)
	dest := "/destinations/" + c.create("/destinations", testVault)
	iss := "/issuers/" + c.create("/issuers", testIssuer)
	for _, path := range []string{dest, iss, "/destinations", "/issuers"} {
		_, body := c.do("GET", path, "", 200)
		if !strings.Contains(body, `"secrets_set":{`) {
			t.Errorf("%s does not say which secrets are set: %s", path, body)
		}
	}
	// Changing something else keeps the secret.
	c.do("PATCH", dest, `{"name":"vault2"}`, 200)
	c.do("PATCH", iss, `{"name":"le2"}`, 200)
	// Pointing it at another server must not send the stored secret there.
	c.do("PATCH", dest, `{"config":{"address":"https://evil.test"}}`, 400)
	c.do("PATCH", dest, `{"config":{"address":"https://other.test"},"secrets":{"secret_id":"hush-3"}}`, 200)
	c.do("PATCH", dest, `{"secrets":{"secret_id":""}}`, 400)
	c.do("PATCH", dest, `{"secrets":{"hush-4":"hush-5"}}`, 400)

	d, err := st.Tenant(domain.DefaultTenant).GetDestination(t.Context(), uuid.MustParse(strings.TrimPrefix(dest, "/destinations/")))
	if err != nil || d.Name != "vault2" || d.Secrets["secret_id"] != "hush-3" {
		t.Fatalf("stored %v %v", d.Name, err)
	}
	events, err := st.ListRecent(t.Context(), domain.DefaultTenant, 100)
	if err != nil || len(events) != 5 {
		t.Fatalf("%d audit events, %v", len(events), err)
	}
	b, _ := json.Marshal(events)
	for name, text := range map[string]string{"responses": c.seen.String(), "audit log": string(b)} {
		for _, secret := range []string{"hush-1", "hush-3", "hush-5", "aHVzaC0y"} {
			if strings.Contains(text, secret) {
				t.Errorf("%s contain %s", name, secret)
			}
		}
	}
}

func TestAPI_rejectsBadInput(t *testing.T) {
	c, st := newClient(t)
	for _, tc := range []struct{ path, body string }{
		{"/consumers", `{"name":"x","name_patterns":["**"],"tenant_id":"other"}`},
		{"/consumers", `{"name":"x"}`},
		{"/consumers", `{"name":"a/b","name_patterns":["**"]}`},
		{"/consumers", `{"name":"x","name_patterns":["**"]} {}`},
		{"/profiles", `{"name":"x","usage":"other","key_type":"ec256","name_patterns":["**"]}`},
		{"/issuers", `{"name":"x","type":"builtin","config":{"directory_url":"https://ca.test"}}`},
		{"/issuers", `{"name":"x","type":"acme","config":{"directory_url":"http://ca.test"}}`},
		{"/dns-zones", `{"provider":"route53","domain":"a.test","hosted_zone_id":"Z1","access_key":"AKIA"}`},
		{"/dns-zones", `{"provider":"other","domain":"a.test","hosted_zone_id":"Z1"}`},
		{"/destinations", strings.Replace(testVault, "https:", "http:", 1)},
		{"/destinations", strings.Replace(testVault, "certs/{name}", "certs/fixed", 1)},
		{"/destinations", strings.Replace(testVault, "certs/{name}", "../{name}", 1)},
		{"/certificates", manualCert("a", `,"status":"issued"`)},
		{"/certificates", manualCert("a/b", ``)},
		{"/certificates", manualCert("_wildcard.a", ``)},
		{"/certificates", manualCert("a..b", ``)},
		{"/certificates", manualCert("a", `,"consumer_id":"`+uuid.NewString()+`"`)},
		{"/certificates", manualCert("a", `,"destination_ids":["`+uuid.NewString()+`"]`)},
		{"/certificates", `{"name":"a","provider_kind":"acme","domains":["a.test"]}`},
		{"/certificates", `{"name":"a","provider_kind":"acme","acme_provider":"buypass","domains":["a.test"]}`},
		{"/certificates", `{"name":"a","provider_kind":"acme","acme_provider":"custom","domains":["a.test"]}`},
		{"/credentials", `{"name":"x","role":"root","expires_at":"2099-01-01T00:00:00Z"}`},
		{"/credentials", `{"name":"x","role":"consumer","expires_at":"2099-01-01T00:00:00Z"}`},
		{"/credentials", `{"name":"x","role":"viewer","expires_at":"2001-01-01T00:00:00Z"}`},
		{"/tenants", `{"name":""}`},
		{"/tenants/default/credentials", `{"name":"x","expires_at":"2001-01-01T00:00:00Z"}`},
		// These have another year in UTC, which cannot be written as RFC 3339.
		{"/certificates", manualCert("a", `,"sunset_at":"9999-12-31T23:59:59-01:00"`)},
		{"/certificates", manualCert("a", `,"sunset_at":"0001-01-01T00:00:00+01:00"`)},
		{"/credentials", `{"name":"x","role":"viewer","expires_at":"9999-12-31T23:59:59-01:00"}`},
	} {
		c.do("POST", tc.path, tc.body, http.StatusBadRequest)
	}
	if events, err := st.ListRecent(t.Context(), domain.DefaultTenant, 10); err != nil || len(events) != 0 {
		t.Errorf("logged something that did not happen: %+v %v", events, err)
	}
	c.do("POST", "/consumers", `{"name":"`+strings.Repeat("x", maxBody)+`"}`, http.StatusRequestEntityTooLarge)
	c.do("GET", "/nothing", "", http.StatusNotFound)
	c.do("PUT", "/consumers", "", http.StatusMethodNotAllowed)
}

// racingStores changes an object just after a request has read it.
type racingStores struct {
	port.Stores
	afterRead func(port.TenantStore)
}

type racingStore struct {
	port.TenantStore
	afterRead func(port.TenantStore)
}

func (r racingStores) Tenant(id domain.TenantID) port.TenantStore {
	return racingStore{r.Stores.Tenant(id), r.afterRead}
}

func (r racingStore) GetCertificate(ctx context.Context, id uuid.UUID) (*domain.Certificate, error) {
	c, err := r.TenantStore.GetCertificate(ctx, id)
	r.afterRead(r.TenantStore)
	return c, err
}

func (r racingStore) GetProfile(ctx context.Context, id uuid.UUID) (*domain.Profile, error) {
	p, err := r.TenantStore.GetProfile(ctx, id)
	r.afterRead(r.TenantStore)
	return p, err
}

// Without the check, an operator's change would give the old consumer its access back.
func TestAPI_updateOfChangedObject(t *testing.T) {
	c, st := newClient(t)
	consumer := c.create("/consumers", `{"name":"shop","name_patterns":["**"]}`)
	id := c.create("/certificates", manualCert("a", `,"consumer_id":"`+consumer+`"`))
	profile := c.create("/profiles", `{"name":"web","usage":"server","key_type":"ec256","name_patterns":["**"]}`)
	c.srv = serveStores(t, st, racingStores{st, func(s port.TenantStore) {
		cert, err := s.GetCertificate(t.Context(), uuid.MustParse(id))
		if err == nil {
			cert.ConsumerID = nil
			err = s.UpdateCertificate(t.Context(), cert)
		}
		if err != nil {
			t.Error(err)
		}
		p, err := s.GetProfile(t.Context(), uuid.MustParse(profile))
		if err == nil {
			p.NamePatterns = []string{"a.test"}
			err = s.UpdateProfile(t.Context(), p)
		}
		if err != nil {
			t.Error(err)
		}
	}})
	for _, path := range []string{"/certificates/" + id, "/profiles/" + profile} {
		body := `{"name":"b"}`
		if got, _ := c.do("PATCH", path, body, http.StatusConflict); got["error"].(object)["code"] != "changed" {
			t.Errorf("%s: %v", path, got)
		}
	}
	cert, err := st.Tenant(domain.DefaultTenant).GetCertificate(t.Context(), uuid.MustParse(id))
	if err != nil || cert.ConsumerID != nil || cert.Name != "a" {
		t.Errorf("got %+v %v", cert, err)
	}
}

func TestAPI_updateFromAnOldRead(t *testing.T) {
	c, _ := newClient(t)
	paths := []string{
		"/certificates/" + c.create("/certificates", manualCert("a", "")),
		"/consumers/" + c.create("/consumers", `{"name":"a","name_patterns":["**"]}`),
		"/profiles/" + c.create("/profiles", `{"name":"a","usage":"server","key_type":"ec256","name_patterns":["**"]}`),
		"/issuers/" + c.create("/issuers", testIssuer),
		"/destinations/" + c.create("/destinations", testVault),
	}
	zone := c.create("/dns-zones", `{"provider":"route53","domain":"a.test","hosted_zone_id":"Z1"}`)
	for _, path := range append(paths, "/dns-zones/"+zone, "/tenants/default/dns-zones/"+zone) {
		field := "name"
		if strings.Contains(path, "zones") {
			field = "domain"
		}
		read, _ := c.do("GET", path, "", 200)
		body := func(name string) string { return fmt.Sprintf(`{%q:%q,"revision":%v}`, field, name, read["revision"]) }
		written, _ := c.do("PATCH", path, body("first.test"), 200)
		if written["revision"] != read["revision"].(float64)+1 {
			t.Errorf("%s: revision %v after %v", path, written["revision"], read["revision"])
		}
		refused, _ := c.do("PATCH", path, body("second.test"), http.StatusConflict)
		if now, _ := c.do("GET", path, "", 200); now[field] != "first.test" || refused["error"].(object)["code"] != "changed" {
			t.Errorf("%s: %v, then %v", path, refused, now)
		}
		c.do("PATCH", path, fmt.Sprintf(`{%q:"third.test"}`, field), 200) // without a revision, the last one wins
	}
}

func TestAPI_removedProvider(t *testing.T) {
	c, st := newClient(t)
	for _, provider := range []domain.ACMEProviderName{"", "buypass"} {
		cert := &domain.Certificate{
			Name: "old" + string(provider), ProviderKind: domain.ProviderKindACME, ACMEProvider: provider, Domains: []string{"a.test"},
			Status: domain.StatusIssued, RenewalEnabled: true,
		}
		if err := st.Tenant(domain.DefaultTenant).CreateCertificate(t.Context(), cert); err != nil {
			t.Fatal(err)
		}
		path := "/certificates/" + cert.ID.String()
		c.do("PATCH", path, `{"metadata":{"a":"b"}}`, http.StatusBadRequest)
		c.do("PATCH", path, `{"renewal_enabled":false}`, http.StatusOK)
		c.do("PATCH", path, `{"renewal_enabled":true}`, http.StatusBadRequest)
		c.do("PATCH", path, `{"acme_provider":"other"}`, http.StatusBadRequest)
		c.do("PATCH", path, `{"renewal_enabled":true,"acme_provider":"letsencrypt"}`, http.StatusOK)
	}
}

func TestAPI_deleteWhileReferenced(t *testing.T) {
	c, _ := newClient(t)
	profile := c.create("/profiles", `{"name":"web","usage":"server","key_type":"ec256","name_patterns":["**"]}`)
	issuer := c.create("/issuers", testIssuer)
	dest := c.create("/destinations", testVault)
	consumer := c.create("/consumers", `{"name":"shop","name_patterns":["*.test"],"profile_ids":["`+profile+`"],"issuer_ids":["`+issuer+`"]}`)
	cert := c.create("/certificates", manualCert("a", `,"consumer_id":"`+consumer+`","profile_id":"`+profile+`","destination_ids":["`+dest+`"]`))
	paths := []string{"/profiles/" + profile, "/issuers/" + issuer, "/destinations/" + dest, "/consumers/" + consumer}
	for _, p := range paths {
		c.do("DELETE", p, "", http.StatusConflict)
	}
	c.do("DELETE", "/certificates/"+cert, "", http.StatusNoContent)
	for _, p := range []string{paths[3], paths[0], paths[1], paths[2]} {
		c.do("DELETE", p, "", http.StatusNoContent)
		c.do("GET", p, "", http.StatusNotFound)
	}
}

func TestAPI_consumerPolicy(t *testing.T) {
	c, _ := newClient(t)
	profile := c.create("/profiles", `{"name":"web","usage":"server","key_type":"ec256","name_patterns":["**"]}`)
	consumer := c.create("/consumers", `{"name":"shop","name_patterns":["*.shop.test"]}`)
	in := `,"consumer_id":"` + consumer + `"`
	c.do("POST", "/certificates", manualCert("a", in), http.StatusBadRequest)
	ok := `{"name":"a","provider_kind":"manual","domains":["WWW.shop.test"]` + in
	c.do("POST", "/certificates", ok+`,"profile_id":"`+profile+`"}`, http.StatusBadRequest)
	id := c.create("/certificates", ok+`}`)
	c.do("PATCH", "/certificates/"+id, `{"domains":["evil.test"]}`, http.StatusBadRequest)
	c.do("PATCH", "/certificates/"+id, `{"metadata":{"k":"v"}}`, http.StatusOK)
	got, _ := c.do("GET", "/certificates/"+id, "", http.StatusOK)
	if got["domains"].([]any)[0] != "www.shop.test" || got["metadata"].(object)["k"] != "v" || got["consumer_id"] != consumer {
		t.Fatalf("got %v", got)
	}
}

func TestAPI_deliveryPaths(t *testing.T) {
	c, st := newClient(t)
	byConsumer := c.create("/destinations", strings.Replace(testVault, "certs/{name}", "{tenant}/{consumer}/{name}", 1))
	flat := c.create("/destinations", strings.Replace(testVault, `"vault"`, `"flat"`, 1))
	shop := c.create("/consumers", `{"name":"shop","name_patterns":["**"]}`)
	blog := c.create("/consumers", `{"name":"blog","name_patterns":["**"]}`)
	in := func(consumer, dest string) string {
		return `,"consumer_id":"` + consumer + `","destination_ids":["` + dest + `"]`
	}

	id := c.create("/certificates", manualCert("*.a.test", in(shop, byConsumer)))
	got, _ := c.do("GET", "/certificates/"+id, "", 200)
	if p := got["delivery_paths"].(object)[byConsumer]; p != "default/shop/_wildcard.a.test" {
		t.Fatalf("path %v", p)
	}
	// Names are unique within a consumer only, but a path has room for one certificate.
	c.do("POST", "/certificates", manualCert("*.a.test", `,"consumer_id":"`+shop+`"`), http.StatusConflict)
	c.create("/certificates", manualCert("*.a.test", in(blog, byConsumer)))
	c.do("PATCH", "/certificates/"+id, `{"destination_ids":["`+byConsumer+`","`+flat+`"]}`, 200)
	c.do("POST", "/certificates", manualCert("*.a.test", `,"destination_ids":["`+flat+`"]`), http.StatusConflict)
	c.do("POST", "/certificates", manualCert("b", `,"destination_ids":["`+byConsumer+`"]`), http.StatusBadRequest) // no consumer

	// Whatever a path was made from stays while the path is used.
	c.do("PATCH", "/consumers/"+shop, `{"name":"store"}`, http.StatusConflict)
	c.do("PATCH", "/destinations/"+flat, `{"config":{"path_template":"x/{name}"}}`, http.StatusConflict)
	c.do("PATCH", "/certificates/"+id, `{"destination_ids":[]}`, 200)
	c.do("PATCH", "/consumers/"+shop, `{"name":"store"}`, 200)
	c.do("PATCH", "/destinations/"+flat, `{"config":{"path_template":"x/{name}"}}`, 200)

	// Older versions allowed any text as a name.
	old := &domain.Certificate{Name: "my old cert!", ProviderKind: domain.ProviderKindManual, Domains: []string{"o.test"}, Status: domain.StatusDraft}
	if err := st.Tenant(domain.DefaultTenant).CreateCertificate(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	path := "/certificates/" + old.ID.String()
	c.do("PATCH", path, `{"renewal_enabled":true}`, 200)
	c.do("PATCH", path, `{"destination_ids":["`+flat+`"]}`, http.StatusBadRequest)
	c.do("PATCH", path, `{"name":"old","destination_ids":["`+flat+`"]}`, 200)
}

func TestAPI_privateKeyDownload(t *testing.T) {
	c, st := newClient(t)
	store := st.Tenant(domain.DefaultTenant)
	id := c.create("/certificates", manualCert("a", ""))
	c.do("GET", "/certificates/"+id+"/versions/latest", "", http.StatusNotFound)
	now := time.Now()
	for _, key := range []string{"very-private", ""} {
		v := &domain.CertificateVersion{CertificateID: uuid.MustParse(id), NotBefore: now, NotAfter: now.Add(time.Hour), PrivateKeyPEM: []byte(key)}
		if err := store.InsertCertificateVersion(t.Context(), v); err != nil {
			t.Fatal(err)
		}
	}
	_, body := c.do("GET", "/certificates/"+id+"/versions", "", 200)
	var list []versionDTO
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 2 {
		t.Fatal(body, err)
	}
	if list[0].Sequence != 2 || list[1].Sequence != 1 || list[0].HasPrivateKey || !list[1].HasPrivateKey {
		t.Fatalf("got %+v", list)
	}
	c.do("GET", "/certificates/"+id+"/versions/"+list[1].ID, "", 200)
	c.do("GET", "/certificates/"+id+"/versions/latest/private-key", "", http.StatusNotFound)
	if strings.Contains(c.seen.String(), "very-private") {
		t.Fatal("the key is in an ordinary response")
	}
	if _, body := c.do("GET", "/certificates/"+id+"/versions/"+list[1].ID+"/private-key", "", 200); body != "very-private" {
		t.Fatalf("got %q", body)
	}
	events, err := st.ListRecent(t.Context(), domain.DefaultTenant, 1)
	if err != nil || events[0].Action != domain.AuditKeyRead || events[0].Actor != "alice" || events[0].Details["version_id"] != list[1].ID {
		t.Fatalf("audit %+v %v", events, err)
	}
}

func TestAPI_clientProfileNeedsAnotherIssuer(t *testing.T) {
	st := apiTestStore(t)
	srv := serve(t, st)
	send := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, string(b)
	}
	create := func(path, body string) string {
		t.Helper()
		status, text := send("POST", path, body)
		var out struct{ ID string }
		if err := json.Unmarshal([]byte(text), &out); err != nil || status != http.StatusCreated {
			t.Fatalf("%s: %d %s", path, status, text)
		}
		return out.ID
	}
	profile := create("/profiles", `{"name":"mtls","usage":"client","key_type":"ec256","name_patterns":["**"]}`)
	issuer := create("/issuers", `{"name":"le","type":"acme","config":{"directory_url":"https://ca.test/dir"}}`)
	manual := create("/certificates", `{"name":"m","provider_kind":"manual","domains":["a.test"],"profile_id":"`+profile+`"}`)
	for _, tc := range [][3]string{
		{"POST", "/certificates", `{"name":"x","provider_kind":"acme","domains":["a.test"],"issuer_id":"` + issuer + `","profile_id":"` + profile + `"}`},
		{"POST", "/certificates", `{"name":"x","provider_kind":"acme","domains":["a.test"],"acme_provider":"letsencrypt","profile_id":"` + profile + `"}`},
		{"PATCH", "/certificates/" + manual, `{"provider_kind":"acme","acme_provider":"letsencrypt"}`},
	} {
		if status, text := send(tc[0], tc[1], tc[2]); status != http.StatusBadRequest || !strings.Contains(text, "client certificates") {
			t.Errorf("%s %s %s: %d %s", tc[0], tc[1], tc[2], status, text)
		}
	}
	if status, text := send("PATCH", "/certificates/"+manual, `{"provider_kind":"acme","issuer_id":"`+issuer+`","profile_id":null}`); status != http.StatusOK {
		t.Errorf("without the profile: %d %s", status, text)
	}
}

func TestAPI_issuerOfManualCertificate(t *testing.T) {
	c, _ := newClient(t)
	issuer := c.create("/issuers", testIssuer)
	assign := `{"issuer_id":"` + issuer + `"}`
	path := "/certificates/" + c.create("/certificates", manualCert("m", ""))
	expect := func(kind string, issuer any) {
		t.Helper()
		if o, _ := c.do("GET", path, "", 200); o["provider_kind"] != kind || o["issuer_id"] != issuer {
			t.Errorf("provider_kind %v, issuer_id %v", o["provider_kind"], o["issuer_id"])
		}
	}
	c.do("POST", "/certificates", manualCert("x", `,"issuer_id":"`+issuer+`"`), 400)
	c.do("PATCH", path, `{"provider_kind":"manual","issuer_id":"`+issuer+`"}`, 400)
	c.do("PATCH", path, `{"name":"m2"}`, 200)
	c.do("PATCH", path, `{"issuer_id":null}`, 200)
	expect("manual", nil)
	c.do("PATCH", path, assign, 200)
	expect("acme", issuer)
	c.do("PATCH", path, `{"name":"m3"}`, 200)
	expect("acme", issuer)
	c.do("PATCH", path, `{"provider_kind":"manual"}`, 400)
	c.do("PATCH", path, `{"provider_kind":"manual","issuer_id":null}`, 200)
	expect("manual", nil)
}

// The kind follows from the issuer's type, and the settings for ACME go with it.
func TestAPI_kindFollowsIssuer(t *testing.T) {
	c, st := newClient(t)
	ours := &domain.Issuer{Name: "ours", Type: domain.IssuerBuiltin, Config: []byte(`{}`)}
	if err := st.Tenant(domain.DefaultTenant).CreateIssuer(t.Context(), ours); err != nil {
		t.Fatal(err)
	}
	builtin, le := ours.ID.String(), c.create("/issuers", testIssuer)
	created, _ := c.do("POST", "/certificates", `{"name":"new","domains":["a.test"],"issuer_id":"`+builtin+`"}`, http.StatusCreated)
	if created["provider_kind"] != "internal" || created["source"] != "internal" {
		t.Errorf("got %v", created)
	}
	id := c.create("/certificates", `{"name":"old","domains":["a.test"],"provider_kind":"acme","acme_provider":"letsencrypt","challenge_type":"http-01"}`)
	for _, step := range []struct{ body, kind string }{
		{`{"issuer_id":"` + builtin + `"}`, "internal"},
		{`{"issuer_id":"` + le + `","challenge_type":"http-01"}`, "acme"},
		{`{"issuer_id":"` + builtin + `","provider_kind":"internal"}`, "internal"},
		{`{"name":"renamed"}`, "internal"},
		{`{"issuer_id":null,"provider_kind":"manual"}`, "manual"},
	} {
		got, _ := c.do("PATCH", "/certificates/"+id, step.body, http.StatusOK)
		if got["provider_kind"] != step.kind || step.kind == "internal" && (got["challenge_type"] != nil || got["acme_provider"] != nil) {
			t.Errorf("%s: got %v", step.body, got)
		}
	}
	for body, want := range map[string]string{
		`{"provider_kind":"internal"}`:                                                         "needs an issuer_id",
		`{"provider_kind":"acme","issuer_id":"` + builtin + `"}`:                               "needs the provider_kind internal",
		`{"provider_kind":"internal","issuer_id":"` + le + `"}`:                                "needs the provider_kind acme",
		`{"provider_kind":"manual","issuer_id":"` + builtin + `"}`:                             "cannot have the provider_kind manual",
		`{"provider_kind":"internal","issuer_id":"` + builtin + `","challenge_type":"dns-01"}`: "challenge_type",
	} {
		if _, text := c.do("PATCH", "/certificates/"+id, body, http.StatusBadRequest); !strings.Contains(text, want) {
			t.Errorf("%s: got %s", body, text)
		}
	}
	if _, text := c.do("POST", "/issuers", `{"name":"x","type":"acme","config":{"directory":"x"}}`, http.StatusBadRequest); !strings.Contains(text, `config.directory`) {
		t.Errorf("got %s", text)
	}
}
